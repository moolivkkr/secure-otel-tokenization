// Package perf compares the patternredact and tokenize processors on identical log batches.
//
//	go test -run '^$' -bench . -benchmem
package perf

import (
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processortest"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor"
	"github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

const batchSize = 100

// keyExt: in-memory key provider extension (no registry I/O, so only processing is measured).
type keyExt struct {
	component.StartFunc
	component.ShutdownFunc
	keys map[string]*tokencrypto.ClassKeys
}

func (k *keyExt) ClassKeys(_ context.Context, c string) (*tokencrypto.ClassKeys, error) {
	return k.keys[c], nil
}
func (*keyExt) RegisterDEK(context.Context, tokencrypto.WrappedDEK) error { return nil }

type host struct {
	component.Host
	ext map[component.ID]component.Component
}

func (h host) GetExtensions() map[component.ID]component.Component { return h.ext }

var keysID = component.MustNewID("keys")

func newHost(b *testing.B) component.Host {
	a, _, err := tokencrypto.GenerateKeysets([]string{"card", "ssn", "email", "iban", "phone"}, 1)
	if err != nil {
		b.Fatal(err)
	}
	p := filepath.Join(b.TempDir(), "a.json")
	if err := tokencrypto.WriteJSON(p, a); err != nil {
		b.Fatal(err)
	}
	keys, err := tokencrypto.LoadAgentKeys(p)
	if err != nil {
		b.Fatal(err)
	}
	return host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: &keyExt{keys: keys}}}
}

// batch builds batchSize ~1 KiB JSON-ish log records; every piiEvery-th carries card, email, ssn.
func batch(rng *rand.Rand, piiEvery int) plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	rl.Resource().Attributes().PutStr("host.name", "ws-1234.corp.example")
	lrs := rl.ScopeLogs().AppendEmpty().LogRecords()
	for i := range batchSize {
		var sb strings.Builder
		fmt.Fprintf(&sb, `{"ts":"2026-10-15T08:%02d:%02d.%03dZ","level":"info","trace_id":"%016x%016x",`,
			rng.IntN(60), rng.IntN(60), rng.IntN(1000), rng.Uint64(), rng.Uint64())
		if piiEvery > 0 && i%piiEvery == 0 {
			sb.WriteString(`"msg":"refund card 4111 1111 1111 1111 to alice.smith@example.com ssn 123-45-6789",`)
		}
		for sb.Len() < 1024 {
			fmt.Fprintf(&sb, `"http.route":"/api/v2/orders/{id}","status":%d,"duration_ms":%d.%d,"received_at_ms":17605152%05d,`,
				200+rng.IntN(300), rng.IntN(900), rng.IntN(10), rng.IntN(100000))
		}
		lr := lrs.AppendEmpty()
		lr.Body().SetStr(sb.String()[:1024])
		lr.Attributes().PutStr("http.method", "POST")
		lr.Attributes().PutStr("user.agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
	}
	return ld
}

type stage func(next consumer.Logs) processor.Logs

func run(b *testing.B, h component.Host, piiEvery int, stages ...stage) {
	rng := rand.New(rand.NewPCG(1, 2))
	batches := make([]plog.Logs, 32)
	for i := range batches {
		batches[i] = batch(rng, piiEvery)
	}
	var next consumer.Logs = consumertest.NewNop()
	var procs []processor.Logs
	for i := len(stages) - 1; i >= 0; i-- {
		p := stages[i](next)
		procs = append(procs, p)
		next = p
	}
	for _, p := range procs {
		if err := p.Start(context.Background(), h); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.SetBytes(batchSize * 1024)
	work := make([]plog.Logs, len(batches))
	for i := 0; b.Loop(); i++ {
		b.StopTimer() // processors mutate in place: give each iteration a fresh copy
		j := i % len(batches)
		work[j] = plog.NewLogs()
		batches[j].CopyTo(work[j])
		b.StartTimer()
		if err := next.ConsumeLogs(context.Background(), work[j]); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*batchSize), "ns/record")
	for _, p := range procs {
		_ = p.Shutdown(context.Background())
	}
}

func redact(b *testing.B) stage {
	f := patternredactprocessor.NewFactory()
	return func(next consumer.Logs) processor.Logs {
		p, err := f.CreateLogs(context.Background(), processortest.NewNopSettings(f.Type()), f.CreateDefaultConfig(), next)
		if err != nil {
			b.Fatal(err)
		}
		return p
	}
}

func tokenize(b *testing.B) stage {
	f := tokenizeprocessor.NewFactory()
	return func(next consumer.Logs) processor.Logs {
		cfg := f.CreateDefaultConfig().(*tokenizeprocessor.Config)
		cfg.KeyProvider = keysID
		cfg.IncludeCredentialsPack = false // PII rules only, as in the original comparison
		p, err := f.CreateLogs(context.Background(), processortest.NewNopSettings(f.Type()), cfg, next)
		if err != nil {
			b.Fatal(err)
		}
		return p
	}
}

func BenchmarkLogs(b *testing.B) {
	h := newHost(b)
	for _, mix := range []struct {
		name     string
		piiEvery int
	}{{"no-pii", 0}, {"pii-5pct", 20}, {"pii-every-record", 1}} {
		b.Run("redact/"+mix.name, func(b *testing.B) { run(b, h, mix.piiEvery, redact(b)) })
		b.Run("tokenize/"+mix.name, func(b *testing.B) { run(b, h, mix.piiEvery, tokenize(b)) })
		b.Run("tokenize+redact/"+mix.name, func(b *testing.B) { run(b, h, mix.piiEvery, tokenize(b), redact(b)) })
	}
}
