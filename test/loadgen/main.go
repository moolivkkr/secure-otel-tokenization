// Command loadgen drives sustained end-to-end load: it sends log records over OTLP/gRPC at a
// fixed rate to the agent and runs the OTLP/gRPC sink the gateway exports to. Each record carries
// its send time, so the sink measures end-to-end latency; the sink also checks that no planted PII
// value arrives in cleartext and, with -decoys, how many planted decoys (text that looks like PII
// but is not) arrive unchanged. Result: one JSON object on stdout.
//
//	loadgen -target 127.0.0.1:4317 -sink 127.0.0.1:4330 -rate 2000 -duration 5m -size 1024 -pii 2
//	loadgen ... -corpus test/perf/corpus.json -decoys 3
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	_ "google.golang.org/grpc/encoding/gzip" // the gateway exports gzip-compressed OTLP
)

// pii are golden-corpus values (public test numbers / reserved examples), cycled per record.
var pii = []string{
	"4111 1111 1111 1111", "123-45-6789", "alice.smith@example.com", "GB82 WEST 1234 5698 7654 32", "+14155550123",
	"5555555555554444", "219-09-9999", "Bob_O+tag@sub.example.co.uk", "DE89370400440532013000", "+447911123456",
}

const filler = `{"ts":"2026-10-15T08:00:00.123Z","level":"info","service":"checkout","route":"/api/v2/orders/{id}",` +
	`"status":200,"duration_ms":12.5,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","msg":"order item reservation completed",` +
	`"user_agent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15","inventory":42,"cache":"hit"} `

// decoy is text that looks like PII but is not; needle is the part that must arrive unchanged.
type decoy struct {
	Kind, Text, Needle string
}

var decoys []decoy

// loadCorpus replaces the built-in PII values and sets the decoys from a JSON corpus file.
func loadCorpus(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var c struct {
		Valid  []string `json:"valid"`
		Decoys []decoy  `json:"decoys"`
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return fmt.Errorf("corpus %s: %w", path, err)
	}
	if len(c.Valid) == 0 {
		return fmt.Errorf("corpus %s: no valid values", path)
	}
	pii, decoys = c.Valid, c.Decoys
	return nil
}

// body builds a message of size bytes (longer only if the planted items alone exceed it) with
// nPII values and nDecoy decoys interleaved and spread through it.
func body(seq, size, nPII, nDecoy int) (string, []string) {
	var items, planted []string
	for i, v, d := 0, 0, 0; i < nPII+nDecoy; i++ {
		if v < nPII && (d >= nDecoy || i%2 == 0) {
			pv := pii[(seq+v)%len(pii)]
			items, planted = append(items, " pii=\""+pv+"\" "), append(planted, pv)
			v++
		} else {
			items = append(items, " "+decoys[(seq+d)%len(decoys)].Text+" ")
			d++
		}
	}
	var sb strings.Builder
	slot := max(size/(len(items)+1), 1)
	for i, it := range items {
		for sb.Len() < (i+1)*slot-40 {
			sb.WriteString(filler[:min(len(filler), (i+1)*slot-40-sb.Len())])
		}
		sb.WriteString(it)
	}
	for sb.Len() < size {
		sb.WriteString(filler[:min(len(filler), size-sb.Len())])
	}
	return sb.String(), planted
}

type sink struct {
	plogotlp.UnimplementedGRPCServer
	mu        sync.Mutex
	latencies []time.Duration
	received  atomic.Int64
	leaks     atomic.Int64
	tokens    atomic.Int64
	intact    atomic.Int64 // decoy needles that arrived unchanged
	planted   map[string]bool
	sampleN   int
	sampled   []map[string]any // first sampleN records as received at the sink
	// Per-second series (-series-out), indexed by whole seconds since start: records received
	// and their end-to-end latencies (warm-up included).
	start  time.Time
	secRcv map[int]int64
	secLat map[int][]time.Duration
}

func (s *sink) Export(_ context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	now := time.Now().UnixNano()
	sec := int(time.Since(s.start) / time.Second)
	var lats, all []time.Duration
	var n int64
	for _, rl := range req.Logs().ResourceLogs().All() {
		for _, sl := range rl.ScopeLogs().All() {
			for _, lr := range sl.LogRecords().All() {
				if v, ok := lr.Attributes().Get("loadgen.sent_ns"); ok {
					l := time.Duration(now - v.Int())
					all = append(all, l)
					if _, warm := lr.Attributes().Get("loadgen.warmup"); !warm {
						lats = append(lats, l)
					}
				}
				n++
				b := lr.Body().Str()
				for p := range s.planted {
					if strings.Contains(b, p) {
						s.leaks.Add(1)
					}
				}
				s.tokens.Add(int64(strings.Count(b, "tok:")))
				for _, d := range decoys {
					s.intact.Add(int64(strings.Count(b, d.Needle)))
				}
				s.received.Add(1)
				if s.sampleN > 0 {
					s.mu.Lock()
					if len(s.sampled) < s.sampleN {
						s.sampled = append(s.sampled, map[string]any{"body": b, "attributes": lr.Attributes().AsRaw()})
					}
					s.mu.Unlock()
				}
			}
		}
	}
	s.mu.Lock()
	s.latencies = append(s.latencies, lats...)
	s.secRcv[sec] += n
	s.secLat[sec] = append(s.secLat[sec], all...)
	s.mu.Unlock()
	return plogotlp.NewExportResponse(), nil
}

type result struct {
	Size, PII       int
	WarmupS         float64
	Rate            int
	DurationS       float64
	Sent, Received  int64
	Lost            int64
	AchievedRate    float64
	LatencyP50ms    float64
	LatencyP95ms    float64
	LatencyP99ms    float64
	LatencyMaxms    float64
	CleartextLeaks  int64
	TokensPerRecord float64
	SendErrors      int64
	Decoys          int
	DecoysPlanted   int64   // decoys in received records
	DecoysIntact    int64   // of those, arrived unchanged (not tokenized, masked or cut)
	DecoyIntactPct  float64 // 100 = no false positives
	// StartUptimeS is /proc/uptime when sending began (Linux), to align -series-out with samples
	// taken elsewhere on the same host; 0 where unavailable.
	StartUptimeS float64
}

func main() {
	target := flag.String("target", "127.0.0.1:4317", "agent OTLP/gRPC endpoint")
	sinkAddr := flag.String("sink", "127.0.0.1:4330", "sink listen address (gateway exports here)")
	rate := flag.Int("rate", 2000, "records per second")
	duration := flag.Duration("duration", 5*time.Minute, "how long to send")
	size := flag.Int("size", 1024, "log body size in bytes")
	nPII := flag.Int("pii", 2, "PII values per record")
	drain := flag.Duration("drain", 15*time.Second, "wait for in-flight records after sending")
	sampleOut := flag.String("sample-out", "", "write the first -sample-n received records to this JSONL file")
	sampleN := flag.Int("sample-n", 20, "records to sample with -sample-out")
	warmup := flag.Duration("warmup", 15*time.Second, "records sent in this initial period count for loss but not latency")
	corpus := flag.String("corpus", "", "JSON corpus of valid PII values and decoys (default: built-in values, no decoys)")
	nDecoy := flag.Int("decoys", 0, "decoys per record (needs -corpus)")
	seriesOut := flag.String("series-out", "", "write per-second sent/received/latency to this JSONL file")
	flag.Parse()
	if *corpus != "" {
		if err := loadCorpus(*corpus); err != nil {
			log.Fatal(err)
		}
	}
	if *nDecoy > 0 && len(decoys) == 0 {
		log.Fatal("-decoys needs a -corpus with decoys")
	}
	if *nDecoy == 0 {
		decoys = nil // count no needles when none are planted
	}

	s := &sink{planted: map[string]bool{}, secRcv: map[int]int64{}, secLat: map[int][]time.Duration{}}
	if *sampleOut != "" {
		s.sampleN = *sampleN
	}
	for _, v := range pii[:min(len(pii), max(*nPII, 1)*len(pii))] {
		s.planted[v] = true
	}
	if *nPII == 0 {
		s.planted = map[string]bool{}
	}
	lis, err := net.Listen("tcp", *sinkAddr)
	if err != nil {
		log.Fatal(err)
	}
	gs := grpc.NewServer(grpc.MaxRecvMsgSize(256 << 20))
	plogotlp.RegisterGRPCServer(gs, s)
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	conn, err := grpc.NewClient(*target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	client := plogotlp.NewGRPCClient(conn)

	// Pre-build one body per PII/decoy rotation so generation cost stays out of the measurement.
	bodies := make([]string, len(pii)*max(len(decoys), 1))
	for i := range bodies {
		bodies[i], _ = body(i, *size, *nPII, *nDecoy)
	}

	const tick = 10 * time.Millisecond
	perTick := max(*rate/int(time.Second/tick), 1)
	var sent, sendErr atomic.Int64
	var secMu sync.Mutex
	secSent := map[int]int64{}
	startUp := uptime()
	start := time.Now()
	s.mu.Lock()
	s.start = start
	s.mu.Unlock()
	t := time.NewTicker(tick)
	seq := 0
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for now := range t.C {
		if now.Sub(start) >= *duration {
			break
		}
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "loadgen")
		lrs := rl.ScopeLogs().AppendEmpty().LogRecords()
		ns := time.Now().UnixNano()
		warm := now.Sub(start) < *warmup
		for range perTick {
			lr := lrs.AppendEmpty()
			lr.Body().SetStr(bodies[seq%len(bodies)])
			lr.Attributes().PutInt("loadgen.sent_ns", ns)
			if warm {
				lr.Attributes().PutBool("loadgen.warmup", true)
			}
			lr.SetTimestamp(pcommon.Timestamp(ns))
			seq++
		}
		n := int64(perTick)
		sec := int(now.Sub(start) / time.Second)
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if _, err := client.Export(ctx, plogotlp.NewExportRequestFromLogs(ld)); err != nil {
				sendErr.Add(n)
				return
			}
			sent.Add(n)
			secMu.Lock()
			secSent[sec] += n
			secMu.Unlock()
		}()
	}
	t.Stop()
	wg.Wait()
	elapsed := time.Since(start)
	deadline := time.Now().Add(*drain)
	for s.received.Load() < sent.Load() && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}

	s.mu.Lock()
	lats := slices.Clone(s.latencies)
	s.mu.Unlock()
	slices.Sort(lats)
	pct := func(p float64) float64 {
		if len(lats) == 0 {
			return 0
		}
		return float64(lats[min(len(lats)-1, int(float64(len(lats))*p))].Microseconds()) / 1000
	}
	r := result{Size: *size, PII: *nPII, Rate: *rate, WarmupS: warmup.Seconds(), DurationS: elapsed.Seconds(), Sent: sent.Load(),
		Received: s.received.Load(), SendErrors: sendErr.Load(), CleartextLeaks: s.leaks.Load(),
		AchievedRate: float64(s.received.Load()) / elapsed.Seconds(),
		LatencyP50ms: pct(0.50), LatencyP95ms: pct(0.95), LatencyP99ms: pct(0.99), LatencyMaxms: pct(1)}
	r.Lost = r.Sent - r.Received
	r.StartUptimeS = startUp
	r.Decoys, r.DecoysPlanted, r.DecoysIntact = *nDecoy, r.Received*int64(*nDecoy), s.intact.Load()
	if r.DecoysPlanted > 0 {
		r.DecoyIntactPct = 100 * float64(r.DecoysIntact) / float64(r.DecoysPlanted)
	}
	if r.Received > 0 {
		r.TokensPerRecord = float64(s.tokens.Load()) / float64(r.Received)
	}
	if *sampleOut != "" {
		if f, err := os.OpenFile(*sampleOut, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600); err == nil {
			enc := json.NewEncoder(f)
			s.mu.Lock()
			for _, rec := range s.sampled {
				_ = enc.Encode(rec)
			}
			s.mu.Unlock()
			f.Close()
		}
	}
	if *seriesOut != "" {
		if err := writeSeries(*seriesOut, secSent, s); err != nil {
			log.Print(err)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

// writeSeries writes one JSON line per second since start: records sent (by send time), records
// received (by receive time) and the p50/p99 end-to-end latency of those received.
func writeSeries(path string, secSent map[int]int64, s *sink) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	last := 0
	for k := range secSent {
		last = max(last, k)
	}
	for k := range s.secRcv {
		last = max(last, k)
	}
	enc := json.NewEncoder(f)
	for t := 0; t <= last; t++ {
		l := slices.Clone(s.secLat[t])
		slices.Sort(l)
		q := func(p float64) float64 {
			if len(l) == 0 {
				return 0
			}
			return float64(l[min(len(l)-1, int(float64(len(l))*p))].Microseconds()) / 1000
		}
		if err := enc.Encode(map[string]any{"t": t, "sent": secSent[t], "received": s.secRcv[t],
			"p50ms": q(0.5), "p99ms": q(0.99)}); err != nil {
			return err
		}
	}
	return nil
}

// uptime returns /proc/uptime in seconds, or 0 off Linux.
func uptime() float64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	var up float64
	if _, err := fmt.Sscanf(string(data), "%f", &up); err != nil {
		return 0
	}
	return up
}
