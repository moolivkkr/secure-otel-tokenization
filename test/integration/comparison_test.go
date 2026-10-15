package integration

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/open-telemetry/opentelemetry-collector-contrib/processor/redactionprocessor"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processortest"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor"
	"github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"
	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
	"github.com/moolivkkr/opentelemetry-custom/internal/patternengine/rulepacks"
	"github.com/moolivkkr/opentelemetry-custom/internal/pdatawalk"
)

// The four configurations compared on identical input.
const (
	cfgNone     = "1-none"
	cfgUpstream = "2-upstream-redaction"
	cfgPattern  = "3-patternredact"
	cfgTokenize = "4-tokenize"
)

var configs = []string{cfgNone, cfgUpstream, cfgPattern, cfgTokenize}

var keysID = component.MustNewID("keys")

type host struct {
	component.Host
	ext map[component.ID]component.Component
}

func (h host) GetExtensions() map[component.ID]component.Component { return h.ext }

type keyComponent struct {
	component.StartFunc
	component.ShutdownFunc
	*keys
}

// piiRegexes are the PII pack's regexes. Upstream redactionprocessor ships no PII patterns, so
// it gets the same ones as blocked_values (it has no validators to apply on top).
func piiRegexes(t testing.TB) []string {
	p, err := engine.ParseRulePack(rulepacks.PII)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range p.Rules {
		out = append(out, r.Regex)
	}
	return out
}

// pipeline builds one configuration in front of a sink. For tokenize it also returns the key
// store so tokens can be revealed.
func pipeline(t testing.TB, name string, next consumer.Logs) (processor.Logs, *keys) {
	t.Helper()
	ctx := context.Background()
	var (
		p   processor.Logs
		err error
		k   *keys
	)
	h := component.Host(componenttest.NewNopHost())
	switch name {
	case cfgNone:
		return nil, nil
	case cfgUpstream:
		f := redactionprocessor.NewFactory()
		cfg := f.CreateDefaultConfig().(*redactionprocessor.Config)
		cfg.AllowAllKeys = true
		cfg.BlockedValues = piiRegexes(t)
		cfg.Summary = "silent"
		p, err = f.CreateLogs(ctx, processortest.NewNopSettings(f.Type()), cfg, next)
	case cfgPattern:
		f := patternredactprocessor.NewFactory()
		p, err = f.CreateLogs(ctx, processortest.NewNopSettings(f.Type()), f.CreateDefaultConfig(), next)
	case cfgTokenize:
		k = newKeys(t)
		h = host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: keyComponent{keys: k}}}
		f := tokenizeprocessor.NewFactory()
		cfg := f.CreateDefaultConfig().(*tokenizeprocessor.Config)
		cfg.KeyProvider = keysID
		p, err = f.CreateLogs(ctx, processortest.NewNopSettings(f.Type()), cfg, next)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(ctx, h); err != nil {
		t.Fatal(err)
	}
	return p, k
}

// apply runs ld through a configuration and returns the output.
func apply(t testing.TB, name string, ld plog.Logs) (plog.Logs, *keys) {
	t.Helper()
	sink := new(consumertest.LogsSink)
	p, k := pipeline(t, name, sink)
	if p == nil {
		return ld, nil
	}
	if err := p.ConsumeLogs(context.Background(), ld); err != nil {
		t.Fatal(err)
	}
	if err := p.Shutdown(context.Background()); err != nil { // flushes data key registration
		t.Fatal(err)
	}
	return sink.AllLogs()[0], k
}

// allStrings returns every string the walker visits, in order.
func allStrings(ld plog.Logs) []string {
	var out []string
	pdatawalk.Walker{ResourceAttributes: true, Fn: func(s string, _ engine.Scope) (string, bool) {
		out = append(out, s)
		return s, false
	}}.Logs(ld)
	return out
}

// countPII counts occurrences of corpus positives in the strings (each positive is a distinct
// literal; the filler contains none).
func countPII(g *golden, ss []string) int {
	n := 0
	for _, s := range ss {
		for _, vs := range g.Positives {
			for _, v := range vs {
				n += strings.Count(s, v)
			}
		}
	}
	return n
}

// --- datasets ---------------------------------------------------------------------------------

func logsOf(bodies ...string) plog.Logs {
	ld := plog.NewLogs()
	lrs := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	for _, b := range bodies {
		lrs.AppendEmpty().Body().SetStr(b)
	}
	return ld
}

func goldenPositives(g *golden) plog.Logs {
	var bodies []string
	for _, cls := range classes {
		for _, v := range g.Positives[cls] {
			for _, c := range contexts {
				bodies = append(bodies, fmt.Sprintf(c, repeat(v, strings.Count(c, "%s"))...))
			}
		}
	}
	return logsOf(bodies...)
}

func goldenNegatives(g *golden) ([]string, plog.Logs) {
	var bodies []string
	for _, v := range g.Negatives {
		for _, c := range contexts {
			bodies = append(bodies, fmt.Sprintf(c, repeat(v, strings.Count(c, "%s"))...))
		}
	}
	return bodies, logsOf(bodies...)
}

func longMessages(g *golden) plog.Logs {
	rng := rand.New(rand.NewPCG(9, 9))
	var bodies []string
	for _, c := range []struct{ size, pii int }{{64 << 10, 200}, {256 << 10, 500}, {1 << 20, 1500}} {
		m, _ := genMessage(rng, g, c.size, c.pii)
		bodies = append(bodies, m)
	}
	var dense strings.Builder
	for i := range 400 {
		cls := classes[i%len(classes)]
		dense.WriteString(g.Positives[cls][i%len(g.Positives[cls])])
		dense.WriteString(separators[i%len(separators)])
	}
	return logsOf(append(bodies, dense.String())...)
}

// spreadBatch: 5 resources x 100 records, PII spread over string bodies (0-3 values), nested map
// bodies, slices, record attributes and resource attributes; a third of records carry none.
func spreadBatch(g *golden) plog.Logs {
	rng := rand.New(rand.NewPCG(3, 1))
	pick := func(cls string) string { return g.Positives[cls][rng.IntN(len(g.Positives[cls]))] }
	ld := plog.NewLogs()
	for r := range 5 {
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", fmt.Sprintf("svc-%d", r))
		rl.Resource().Attributes().PutStr("owner.contact", pick("email"))
		lrs := rl.ScopeLogs().AppendEmpty().LogRecords()
		for i := range 100 {
			lr := lrs.AppendEmpty()
			lr.Attributes().PutStr("http.route", "/api/v2/orders/{id}")
			switch i % 3 {
			case 0: // no PII at all
				msg, _ := genMessage(rng, g, 512, 0)
				lr.Body().SetStr(msg)
			case 1: // string body with several PII values + PII attributes
				msg, _ := genMessage(rng, g, 1024, 1+rng.IntN(3))
				lr.Body().SetStr(msg)
				lr.Attributes().PutStr("customer.email", pick("email"))
				lr.Attributes().PutStr("payment.card", pick("card"))
			default: // structured body
				m := lr.Body().SetEmptyMap()
				m.PutStr("msg", "payout to "+pick("iban")+" confirmed")
				u := m.PutEmptyMap("user")
				u.PutStr("ssn", pick("ssn"))
				u.PutStr("phone", pick("phone"))
				sl := m.PutEmptySlice("cards")
				sl.AppendEmpty().SetStr(pick("card"))
				sl.AppendEmpty().SetStr("last4 1111")
			}
		}
	}
	return ld
}

// --- comparison -------------------------------------------------------------------------------

type result struct {
	planted, leaked int
	fpAltered       int
	fpProbes        int
	reversible      string
	usPerRecord     float64
}

func TestCompareProcessors(t *testing.T) {
	g := loadGolden(t)
	negBodies, _ := goldenNegatives(g)
	datasets := []struct {
		name string
		make func() plog.Logs
	}{
		{"golden positives", func() plog.Logs { return goldenPositives(g) }},
		{"long + dense messages", func() plog.Logs { return longMessages(g) }},
		{"spread batch (500 records)", func() plog.Logs { return spreadBatch(g) }},
	}

	results := map[string]map[string]*result{}
	for _, cfg := range configs {
		results[cfg] = map[string]*result{}
		for _, ds := range datasets {
			in := ds.make()
			inStrings := allStrings(in)
			copyIn := plog.NewLogs()
			in.CopyTo(copyIn)
			start := time.Now()
			out, k := apply(t, cfg, copyIn)
			elapsed := time.Since(start)
			outStrings := allStrings(out)
			r := &result{planted: countPII(g, inStrings), leaked: countPII(g, outStrings), reversible: "no"}
			r.usPerRecord = float64(elapsed.Microseconds()) / float64(in.LogRecordCount()) // single shot incl. start/stop; see the benchmark
			if cfg == cfgNone {
				r.reversible = "n/a"
			}
			if k != nil {
				z := &tokenizer{keys: k}
				ok := len(inStrings) == len(outStrings)
				for i := 0; ok && i < len(inStrings); i++ {
					back, _ := z.reconstruct(t, outStrings[i])
					ok = back == inStrings[i]
				}
				r.reversible = map[bool]string{true: "yes, exact", false: "BROKEN"}[ok]
			}
			results[cfg][ds.name] = r
		}
		// False positives: near-miss values that must not be touched.
		_, neg := goldenNegatives(g)
		out, _ := apply(t, cfg, neg)
		outStrings := allStrings(out)
		fp := &result{fpProbes: len(negBodies)}
		for i, s := range outStrings {
			if s != negBodies[i] {
				fp.fpAltered++
			}
		}
		results[cfg]["near-miss negatives"] = fp
	}

	// Report.
	var sb strings.Builder
	fmt.Fprintf(&sb, "\n%-24s %-28s %8s %8s %10s %12s\n", "config", "dataset", "planted", "leaked", "us/record", "reversible")
	for _, cfg := range configs {
		names := make([]string, 0, len(datasets))
		for _, ds := range datasets {
			names = append(names, ds.name)
		}
		for _, n := range names {
			r := results[cfg][n]
			fmt.Fprintf(&sb, "%-24s %-28s %8d %8d %10.1f %12s\n", cfg, n, r.planted, r.leaked, r.usPerRecord, r.reversible)
		}
		fp := results[cfg]["near-miss negatives"]
		fmt.Fprintf(&sb, "%-24s %-28s %8s %8s %10s   false positives: %d of %d probes altered\n", cfg, "near-miss negatives", "", "", "", fp.fpAltered, fp.fpProbes)
	}
	t.Log(sb.String())

	// Requirements on our processors; upstream and none are reported, not asserted.
	for _, cfg := range []string{cfgPattern, cfgTokenize} {
		for n, r := range results[cfg] {
			if r.leaked != 0 {
				t.Errorf("%s / %s: %d of %d PII values leaked", cfg, n, r.leaked, r.planted)
			}
			if r.fpAltered != 0 {
				t.Errorf("%s / %s: %d near-miss probes altered", cfg, n, r.fpAltered)
			}
			if cfg == cfgTokenize && r.reversible == "BROKEN" {
				t.Errorf("%s / %s: tokens do not reveal back to the input", cfg, n)
			}
		}
	}
}

// BenchmarkCompareProcessors: throughput of the four configurations on the spread batch.
func BenchmarkCompareProcessors(b *testing.B) {
	g := loadGolden(b)
	src := spreadBatch(g)
	for _, cfg := range configs {
		b.Run(cfg, func(b *testing.B) {
			sink := consumertest.NewNop()
			p, _ := pipeline(b, cfg, sink)
			var next consumer.Logs = sink
			if p != nil {
				next = p
				defer p.Shutdown(context.Background())
			}
			work := plog.NewLogs()
			for b.Loop() {
				b.StopTimer()
				work = plog.NewLogs()
				src.CopyTo(work)
				b.StartTimer()
				if err := next.ConsumeLogs(context.Background(), work); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*src.LogRecordCount())/1000, "us/record")
		})
	}
}
