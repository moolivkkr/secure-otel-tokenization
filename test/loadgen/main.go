// Command loadgen drives sustained end-to-end load: it sends log records over OTLP/gRPC at a
// fixed rate to the agent and runs the OTLP/gRPC sink the gateway exports to. Each record carries
// its send time, so the sink measures end-to-end latency; the sink also checks that no planted PII
// value arrives in cleartext. Result: one JSON object on stdout.
//
//	loadgen -target 127.0.0.1:4317 -sink 127.0.0.1:4330 -rate 2000 -duration 5m -size 1024 -pii 2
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

// body builds a message of exactly size bytes with nPII values spread through it.
func body(seq, size, nPII int) (string, []string) {
	var sb strings.Builder
	var planted []string
	slot := max(size/(nPII+1), 1)
	for i := 0; i < nPII; i++ {
		for sb.Len() < (i+1)*slot-40 {
			sb.WriteString(filler[:min(len(filler), (i+1)*slot-40-sb.Len())])
		}
		v := pii[(seq+i)%len(pii)]
		sb.WriteString(" pii=\"" + v + "\" ")
		planted = append(planted, v)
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
	planted   map[string]bool
	sampleN   int
	sampled   []map[string]any // first sampleN records as received at the sink
}

func (s *sink) Export(_ context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	now := time.Now().UnixNano()
	var lats []time.Duration
	for _, rl := range req.Logs().ResourceLogs().All() {
		for _, sl := range rl.ScopeLogs().All() {
			for _, lr := range sl.LogRecords().All() {
				if v, ok := lr.Attributes().Get("loadgen.sent_ns"); ok {
					if _, warm := lr.Attributes().Get("loadgen.warmup"); !warm {
						lats = append(lats, time.Duration(now-v.Int()))
					}
				}
				b := lr.Body().Str()
				for p := range s.planted {
					if strings.Contains(b, p) {
						s.leaks.Add(1)
					}
				}
				s.tokens.Add(int64(strings.Count(b, "tok:")))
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
	flag.Parse()

	s := &sink{planted: map[string]bool{}}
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

	// Pre-build one body per PII rotation so generation cost stays out of the measurement.
	bodies := make([]string, len(pii))
	for i := range bodies {
		bodies[i], _ = body(i, *size, *nPII)
	}

	const tick = 10 * time.Millisecond
	perTick := max(*rate/int(time.Second/tick), 1)
	var sent, sendErr atomic.Int64
	start := time.Now()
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
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}
