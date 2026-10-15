package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// TestBinaryCompare runs the four configurations through the real collector binary: datasets go
// in over OTLP/gRPC and come back from the binary's otlp_grpc exporter into an in-process sink.
// Same messages and same five PII patterns as TestCompareProcessors; adds end-to-end throughput.
//
//	COLLECTOR_BIN=_build/redact-dev/otelcol-redact-dev go test -run TestBinaryCompare -v .
func TestBinaryCompare(t *testing.T) {
	bin := os.Getenv("COLLECTOR_BIN")
	if bin == "" {
		t.Skip("set COLLECTOR_BIN to the redact-dev collector binary")
	}
	bin, _ = filepath.Abs(bin)
	g := loadGolden(t)
	negBodies, _ := goldenNegatives(g)
	datasets := []struct {
		name string
		make func() plog.Logs
	}{
		{"golden positives", func() plog.Logs { return goldenPositives(g) }},
		{"long + dense messages", func() plog.Logs { return longMessages(g) }},
		{"spread batch (500 records)", func() plog.Logs { return spreadBatch(g) }},
		{"near-miss negatives", func() plog.Logs { _, ld := goldenNegatives(g); return ld }},
	}
	const throughputRounds = 200

	type row struct {
		planted, leaked, fp int
		reversible          string
		usPerRecord         float64
	}
	rows := map[string]map[string]*row{}
	fps := map[string]string{}

	for _, cfg := range []string{cfgNone, cfgUpstream, cfgPattern, cfgTokenize} {
		t.Run(cfg, func(t *testing.T) {
			sink := startSink(t)
			reg := newDEKRegistry(t)
			col := startCollector(t, bin, cfg, sink.port, reg)
			rows[cfg] = map[string]*row{}

			outputs := map[string][]string{}
			for _, ds := range datasets {
				in := ds.make()
				fp := fingerprint(allStrings(in))
				if prev, ok := fps[ds.name]; ok && prev != fp {
					t.Fatalf("%s: input differs from other configurations", ds.name)
				}
				fps[ds.name] = fp
				got := col.send(t, sink, in)
				outputs[ds.name] = got
				rows[cfg][ds.name] = &row{planted: countPII(g, allStrings(in)), leaked: countPII(g, got), reversible: "no"}
			}

			// End-to-end throughput: the spread batch sent repeatedly, one request at a time.
			batch := spreadBatch(g)
			start := time.Now()
			for range throughputRounds {
				col.send(t, sink, batch)
			}
			us := float64(time.Since(start).Microseconds()) / float64(throughputRounds*batch.LogRecordCount())
			rows[cfg]["spread batch (500 records)"].usPerRecord = us

			col.stop(t) // tokenize: flushes data key registration

			for i, s := range outputs["near-miss negatives"] {
				if i < len(negBodies) && s != negBodies[i] {
					rows[cfg]["near-miss negatives"].fp++
				}
			}
			if cfg == cfgNone {
				for _, r := range rows[cfg] {
					r.reversible = "n/a"
				}
			}
			if cfg == cfgTokenize {
				z := &tokenizer{keys: reg.keys}
				for _, ds := range datasets {
					want := allStrings(ds.make())
					var back []string
					for _, s := range outputs[ds.name] {
						b, _ := z.reconstruct(t, s)
						back = append(back, b)
					}
					slices.Sort(want)
					slices.Sort(back)
					rows[cfg][ds.name].reversible = map[bool]string{true: "yes, exact", false: "BROKEN"}[slices.Equal(want, back)]
				}
			}
		})
	}

	var sb strings.Builder
	sb.WriteString("\nReal collector binary, OTLP/gRPC in -> processors -> otlp_grpc out (no batch/queue).\n")
	fmt.Fprintf(&sb, "%-22s %-28s %8s %8s %10s %12s\n", "config", "dataset", "planted", "leaked", "false-pos", "reversible")
	for _, cfg := range []string{cfgNone, cfgUpstream, cfgPattern, cfgTokenize} {
		for _, ds := range datasets {
			r := rows[cfg][ds.name]
			if r == nil {
				continue
			}
			fmt.Fprintf(&sb, "%-22s %-28s %8d %8d %10d %12s\n", cfg, ds.name, r.planted, r.leaked, r.fp, r.reversible)
		}
	}
	fmt.Fprintf(&sb, "\nEnd-to-end us/record (spread batch x%d, sequential requests; includes gRPC in/out):\n", throughputRounds)
	base := rows[cfgNone]["spread batch (500 records)"].usPerRecord
	for _, cfg := range []string{cfgNone, cfgUpstream, cfgPattern, cfgTokenize} {
		u := rows[cfg]["spread batch (500 records)"].usPerRecord
		fmt.Fprintf(&sb, "  %-22s %7.1f us/record   (processing over baseline: %+.1f)\n", cfg, u, u-base)
	}
	t.Log(sb.String())

	for _, cfg := range []string{cfgPattern, cfgTokenize} {
		for name, r := range rows[cfg] {
			if r.leaked != 0 || r.fp != 0 || r.reversible == "BROKEN" {
				t.Errorf("%s / %s: leaked %d, false positives %d, reversible %s", cfg, name, r.leaked, r.fp, r.reversible)
			}
		}
	}
}

// --- sink: receives what the binary exports ---------------------------------------------------

type sink struct {
	plogotlp.UnimplementedGRPCServer
	port int
	mu   sync.Mutex
	got  []string
	recs int
	cond *sync.Cond
}

func (s *sink) Export(_ context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	strs := allStrings(req.Logs())
	s.mu.Lock()
	s.got = append(s.got, strs...)
	s.recs += req.Logs().LogRecordCount()
	s.mu.Unlock()
	s.cond.Broadcast()
	return plogotlp.NewExportResponse(), nil
}

func startSink(t *testing.T) *sink {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sink{port: lis.Addr().(*net.TCPAddr).Port}
	s.cond = sync.NewCond(&s.mu)
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(256 << 20))
	plogotlp.RegisterGRPCServer(srv, s)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return s
}

// take waits for n more records and returns their strings.
func (s *sink) take(t *testing.T, n int) []string {
	deadline := time.Now().Add(60 * time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.recs < n {
		if time.Now().After(deadline) {
			t.Fatalf("sink: got %d of %d records", s.recs, n)
		}
		waitWithTimeout(s.cond, 100*time.Millisecond)
	}
	out := s.got
	s.got, s.recs = nil, 0
	return out
}

func waitWithTimeout(c *sync.Cond, d time.Duration) {
	timer := time.AfterFunc(d, c.Broadcast)
	c.Wait()
	timer.Stop()
}

// --- DEK registry for tokenize -----------------------------------------------------------------

type dekRegistry struct {
	*keys
	url      string
	agentKey string
}

func newDEKRegistry(t *testing.T) *dekRegistry {
	k := newKeys(t)
	// The binary reads the agent side of newKeys' key pairs from a file (dev keyset format).
	agentPath := filepath.Join(t.TempDir(), "agent.json")
	ks := tokencrypto.AgentKeyset{}
	for _, c := range classes {
		ck := k.agent[c]
		ks.Classes = append(ks.Classes, tokencrypto.AgentClassKey{Class: c, Version: ck.Version,
			KEM: ck.RevealPublic.KEM().ID(), Public: ck.RevealPublic.Bytes(), Index: ck.IndexKey})
	}
	if err := tokencrypto.WriteJSON(agentPath, ks); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var d tokencrypto.WrappedDEK
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil || k.opener.CheckDEK(d) != nil {
			http.Error(w, "bad data key", http.StatusUnprocessableEntity)
			return
		}
		_ = k.RegisterDEK(r.Context(), d)
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)
	return &dekRegistry{keys: k, url: srv.URL + "/v1/deks", agentKey: agentPath}
}

// --- collector process ------------------------------------------------------------------------

type collector struct {
	cmd    *exec.Cmd
	client plogotlp.GRPCClient
	log    string
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func yamlList(items []string) string {
	var sb strings.Builder
	for _, s := range items {
		fmt.Fprintf(&sb, "\n          - '%s'", strings.ReplaceAll(s, "'", "''"))
	}
	return sb.String()
}

func startCollector(t *testing.T, bin, cfg string, sinkPort int, reg *dekRegistry) *collector {
	recv, health := freePort(t), freePort(t)
	var procs, procYAML, extYAML string
	exts := "health_check"
	switch cfg {
	case cfgUpstream:
		procs = "redaction"
		procYAML = "redaction:\n        allow_all_keys: true\n        summary: silent\n        blocked_values:" + yamlList(piiRegexes(t))
	case cfgPattern:
		procs = "patternredact"
		procYAML = fmt.Sprintf("patternredact:\n        include_default_pack: false\n        rule_packs: ['%s']", piiMaskPack(t))
	case cfgTokenize:
		procs = "tokenize"
		procYAML = "tokenize:\n        key_provider: devtokenkeys\n        include_credentials_pack: false"
		exts += ", devtokenkeys"
		extYAML = fmt.Sprintf("devtokenkeys:\n        agent_keyset: '%s'\n        registry_endpoint: '%s'", reg.agentKey, reg.url)
	}
	conf := fmt.Sprintf(`
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:%d
        max_recv_msg_size_mib: 256
processors:
      %s
exporters:
  otlp_grpc:
    endpoint: 127.0.0.1:%d
    compression: none
    tls:
      insecure: true
    sending_queue:
      enabled: false
    retry_on_failure:
      enabled: false
extensions:
  health_check:
    endpoint: 127.0.0.1:%d
  %s
service:
  extensions: [%s]
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [otlp]
      processors: [%s]
      exporters: [otlp_grpc]
`, recv, procYAML, sinkPort, health, extYAML, exts, procs)
	if procYAML == "" {
		conf = strings.Replace(conf, "processors:\n      \n", "", 1)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "collector.log")
	logf, _ := os.Create(logPath)
	cmd := exec.Command(bin, "--config", path)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &collector{cmd: cmd, log: logPath}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = logf.Close() })

	healthURL := fmt.Sprintf("http://127.0.0.1:%d/", health)
	for i := 0; ; i++ {
		if resp, err := http.Get(healthURL); err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			break
		}
		if i > 100 {
			out, _ := os.ReadFile(logPath)
			t.Fatalf("collector not healthy:\n%s\nconfig:\n%s", out, conf)
		}
		time.Sleep(100 * time.Millisecond)
	}
	conn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", recv),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(256<<20)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c.client = plogotlp.NewGRPCClient(conn)
	return c
}

// send exports ld to the binary and returns the strings it exported.
func (c *collector) send(t *testing.T, s *sink, ld plog.Logs) []string {
	cp := plog.NewLogs()
	ld.CopyTo(cp)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := c.client.Export(ctx, plogotlp.NewExportRequestFromLogs(cp)); err != nil {
		out, _ := os.ReadFile(c.log)
		t.Fatalf("export: %v\n%s", err, out)
	}
	return s.take(t, ld.LogRecordCount())
}

func (c *collector) stop(t *testing.T) {
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- c.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("collector did not stop")
	}
}
