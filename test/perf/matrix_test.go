package perf

// Basic vs advanced tokenization on the perf corpus (corpus.json), the in-process half of the perf
// matrix (scripts/perf-matrix.sh runs the same configurations as real collectors under CPU limits):
//
//	go test -run TestPerfPacks -v .
//	go test -run '^$' -bench Matrix -benchtime 2s .

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processortest"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"
	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
)

type decoy struct {
	Kind, Text, Needle string
}

type corpus struct {
	Valid  []string `json:"valid"`
	Decoys []decoy  `json:"decoys"`
}

func loadCorpus(t testing.TB) corpus {
	t.Helper()
	data, err := os.ReadFile("corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// body is loadgen's message builder (test/loadgen/main.go); keep the two in step.
func (c corpus) body(seq, size, nPII, nDecoy int) (string, []string) {
	const filler = `{"ts":"2026-10-15T08:00:00.123Z","level":"info","service":"checkout","route":"/api/v2/orders/{id}",` +
		`"status":200,"duration_ms":12.5,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","msg":"order item reservation completed",` +
		`"user_agent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15","inventory":42,"cache":"hit"} `
	var items, planted []string
	for i, v, d := 0, 0, 0; i < nPII+nDecoy; i++ {
		if v < nPII && (d >= nDecoy || i%2 == 0) {
			pv := c.Valid[(seq+v)%len(c.Valid)]
			items, planted = append(items, ` pii="`+pv+`" `), append(planted, pv)
			v++
		} else {
			items = append(items, " "+c.Decoys[(seq+d)%len(c.Decoys)].Text+" ")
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

func (c corpus) logs(n, size, nPII, nDecoy int) plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "loadgen")
	lrs := rl.ScopeLogs().AppendEmpty().LogRecords()
	for i := range n {
		b, _ := c.body(i, size, nPII, nDecoy)
		lrs.AppendEmpty().Body().SetStr(b)
	}
	return ld
}

// tokenizeWith is the perf matrix's tokenize configuration: one rule pack file plus the
// credentials pack, as the collector configs in scripts/perf-matrix.sh use.
func tokenizeWith(t testing.TB, pack string) stage {
	f := tokenizeprocessor.NewFactory()
	return func(next consumer.Logs) processor.Logs {
		cfg := f.CreateDefaultConfig().(*tokenizeprocessor.Config)
		cfg.KeyProvider = keysID
		cfg.IncludePIIPack = false
		cfg.RulePacks = []string{pack}
		p, err := f.CreateLogs(context.Background(), processortest.NewNopSettings(f.Type()), cfg, next)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
}

func packPath(cfg string) string { return "rulepacks/" + cfg + ".yaml" }

// Apples to apples: basic and advanced have the same rules; advanced only adds the
// false-positive stage.
func TestPerfPacksSameRules(t *testing.T) {
	read := func(cfg string) *engine.RulePack {
		data, err := os.ReadFile(packPath(cfg))
		if err != nil {
			t.Fatal(err)
		}
		p, err := engine.ParseRulePack(data)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	basic, adv := read("basic"), read("advanced")
	if len(basic.Rules) != len(adv.Rules) || len(basic.Suppressions) != 0 {
		t.Fatalf("basic: %d rules, %d suppressions; advanced: %d rules", len(basic.Rules), len(basic.Suppressions), len(adv.Rules))
	}
	for i, b := range basic.Rules {
		a := adv.Rules[i]
		if a.ID != b.ID || a.Regex != b.Regex || a.Validator != b.Validator || a.Class != b.Class || a.Action != b.Action {
			t.Errorf("rule %d: basic %s and advanced %s differ beyond false-positive fields", i, b.ID, a.ID)
		}
	}
}

// What each configuration does to the corpus: no PII leaks in either; advanced leaves every decoy
// unchanged, basic tokenizes the ones only context can tell apart.
func TestPerfPacksQuality(t *testing.T) {
	c := loadCorpus(t)
	h := newHost(t)
	for _, cfg := range []string{"basic", "advanced"} {
		sink := new(consumertest.LogsSink)
		p := tokenizeWith(t, packPath(cfg))(sink)
		if err := p.Start(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		const n, nPII = 70, 2
		nDecoy := len(c.Decoys)
		if err := p.ConsumeLogs(context.Background(), c.logs(n, 1024, nPII, nDecoy)); err != nil {
			t.Fatal(err)
		}
		_ = p.Shutdown(context.Background())
		intact, tokens, leaks := 0, 0, 0
		byKind := map[string]int{}
		out := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
		for i := range out.Len() {
			b := out.At(i).Body().Str()
			_, planted := c.body(i, 1024, nPII, nDecoy)
			for _, v := range planted {
				if strings.Contains(b, v) {
					leaks++
				}
			}
			for _, d := range c.Decoys {
				if k := strings.Count(b, d.Needle); k > 0 {
					intact += k
					byKind[d.Kind] += k
				}
			}
			tokens += strings.Count(b, "tok:")
		}
		planted := n * nDecoy
		t.Logf("%-8s leaks=%d tokens/record=%.2f decoys intact %d/%d %v", cfg, leaks, float64(tokens)/n, intact, planted, byKind)
		if leaks != 0 {
			t.Errorf("%s: %d PII values leaked", cfg, leaks)
		}
		switch cfg {
		case "advanced":
			if intact != planted || tokens != n*nPII {
				t.Errorf("advanced: %d/%d decoys intact, %d tokens (want %d)", intact, planted, tokens, n*nPII)
			}
		case "basic":
			if intact >= planted {
				t.Errorf("basic: expected context-only decoys to be tokenized, %d/%d intact", intact, planted)
			}
		}
	}
}

// BenchmarkMatrix: processing cost per record for basic and advanced across message size, valid
// PII values and decoys per record. Single goroutine: the cost of one record on one core.
func BenchmarkMatrix(b *testing.B) {
	c := loadCorpus(b)
	h := newHost(b)
	for _, size := range []int{256, 1024, 8192} {
		for _, nPII := range []int{0, 2, 10} {
			for _, nDecoy := range []int{0, 2, 7} {
				for _, cfg := range []string{"basic", "advanced"} {
					name := fmt.Sprintf("size=%d/pii=%d/decoys=%d/%s", size, nPII, nDecoy, cfg)
					b.Run(name, func(b *testing.B) {
						matrixRun(b, h, c.logs(batchSize, size, nPII, nDecoy), size, tokenizeWith(b, packPath(cfg)))
					})
				}
			}
		}
	}
}

func matrixRun(b *testing.B, h component.Host, src plog.Logs, size int, s stage) {
	p := s(consumertest.NewNop())
	if err := p.Start(context.Background(), h); err != nil {
		b.Fatal(err)
	}
	defer func() { _ = p.Shutdown(context.Background()) }()
	b.ReportAllocs()
	b.SetBytes(int64(batchSize * size))
	for b.Loop() {
		b.StopTimer() // the processor rewrites in place: give each iteration a fresh copy
		work := plog.NewLogs()
		src.CopyTo(work)
		b.StartTimer()
		if err := p.ConsumeLogs(context.Background(), work); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*batchSize), "ns/record")
}
