package patternengine

import (
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moolivkkr/opentelemetry-custom/internal/patternengine/rulepacks"
)

// rules200 is the default pack plus synthetic rules shaped like a large secret-scanning set
// (gitleaks-style): vendor-prefixed tokens, keyword assignments, fixed-format ids. NFR-PERF-03 is
// stated for 200 active rules.
func rules200(tb testing.TB) []*RulePack {
	tb.Helper()
	def, err := ParseRulePack(rulepacks.Default)
	if err != nil {
		tb.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(7, 7))
	word := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('a' + rng.IntN(26))
		}
		return string(b)
	}
	syn := &RulePack{Name: "synthetic", Version: "1"}
	for i := 0; len(def.Rules)+len(syn.Rules) < 200; i++ {
		var re string
		switch i % 4 {
		case 0, 1:
			re = fmt.Sprintf(`\b%s_[A-Za-z0-9]{32,40}\b`, word(3+rng.IntN(3)))
		case 2:
			re = fmt.Sprintf(`(?i)\b%s[_-]?(?:api[_-]?)?(?:key|token|secret)["']?\s*[:=]\s*["']?(?P<secret>[A-Za-z0-9_-]{20,64})`, word(5+rng.IntN(5)))
		default:
			re = fmt.Sprintf(`\b[0-9a-f]{8}-%s-[0-9a-f]{32}\b`, word(4))
		}
		syn.Rules = append(syn.Rules, RuleSpec{ID: fmt.Sprintf("syn-%03d", i), Regex: re})
	}
	return []*RulePack{def, syn}
}

// logValue builds a realistic ~1 KiB log line; dirty values carry two secrets.
func logValue(rng *rand.Rand, dirty bool) string {
	var b strings.Builder
	parts := []string{
		`{"ts":"2026-10-15T08:%02d:%02d.%03dZ","level":"info","service":"checkout","trace_id":"%016x%016x",`,
		`"span_id":"%016x","http.method":"POST","http.route":"/api/v2/orders/{id}/items","http.status_code":%d,`,
		`"user_agent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)",`,
		`"duration_ms":%d.%d,"db.statement":"SELECT id, sku, qty FROM order_items WHERE order_id = $1 LIMIT 100",`,
		`"received_at_ms":17605152%05d,"msg":"order item reservation completed; inventory=%d warehouse=eu-west-%d retry=%d cache=hit",`,
	}
	for b.Len() < 1024 {
		p := parts[rng.IntN(len(parts))]
		switch strings.Count(p, "%") {
		case 1:
			if strings.Contains(p, "%016x") {
				fmt.Fprintf(&b, p, rng.Uint64())
			} else {
				fmt.Fprintf(&b, p, 200+rng.IntN(300))
			}
		case 2:
			fmt.Fprintf(&b, p, rng.IntN(900), rng.IntN(10))
		case 3:
			fmt.Fprintf(&b, p, rng.IntN(1000), rng.IntN(4), rng.IntN(3))
		case 4:
			fmt.Fprintf(&b, p, rng.IntN(100000), rng.IntN(1000), rng.IntN(4), rng.IntN(3))
		case 5:
			fmt.Fprintf(&b, p, rng.IntN(60), rng.IntN(60), rng.IntN(1000), rng.Uint64(), rng.Uint64())
		default:
			b.WriteString(p)
		}
		if dirty && b.Len() > 300 && b.Len() < 420 {
			b.WriteString(`"auth":"Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.c2lnbmF0dXJl","card":"4111 1111 1111 1111",`)
		}
	}
	return b.String()[:1024]
}

func corpus(n int, dirtyEvery int) []string {
	rng := rand.New(rand.NewPCG(3, 4))
	vals := make([]string, n)
	for i := range vals {
		vals[i] = logValue(rng, dirtyEvery > 0 && i%dirtyEvery == 0)
	}
	return vals
}

// combinedRegex is the "single alternation" alternative: one regexp of all rules. It only finds
// spans (no rule attribution, no validators), so it is a lower bound on that approach's cost.
func combinedRegex(tb testing.TB, packs []*RulePack) *regexp.Regexp {
	var alts []string
	for _, p := range packs {
		for _, r := range p.Rules {
			alts = append(alts, "(?:"+strings.ReplaceAll(r.Regex, "(?P<secret>", "(")+")")
		}
	}
	re, err := regexp.Compile(strings.Join(alts, "|"))
	if err != nil {
		tb.Fatal(err)
	}
	return re
}

func BenchmarkRedact1KiB200Rules(b *testing.B) {
	packs := rules200(b)
	e, err := Compile(packs, Options{HashKey: []byte("k")})
	if err != nil {
		b.Fatal(err)
	}
	naive, _ := Compile(packs, Options{HashKey: []byte("k")})
	naive.noPrefilter = true
	combined := combinedRegex(b, packs)

	for _, mix := range []struct {
		name  string
		dirty int
	}{{"clean", 0}, {"dirty", 1}, {"5pct-dirty", 20}} {
		vals := corpus(1000, mix.dirty)
		b.Run("engine/"+mix.name, func(b *testing.B) {
			b.SetBytes(1024)
			for i := 0; b.Loop(); i++ {
				e.Redact(vals[i%len(vals)], ScopeLogBody, nil)
			}
		})
		b.Run("loop-all-rules/"+mix.name, func(b *testing.B) {
			b.SetBytes(1024)
			for i := 0; b.Loop(); i++ {
				naive.Redact(vals[i%len(vals)], ScopeLogBody, nil)
			}
		})
		b.Run("combined-alternation/"+mix.name, func(b *testing.B) {
			b.SetBytes(1024)
			for i := 0; b.Loop(); i++ {
				combined.FindAllStringIndex(vals[i%len(vals)], -1)
			}
		})
	}
}

// TestNFRPerf03 measures p50/p99 per 1 KiB value with 200 rules and gates on the NFR-PERF-03
// target (p99 <= 10µs). Timing gates are noisy on shared runners, so it runs only with PERF_GATE=1.
func TestNFRPerf03(t *testing.T) {
	if os.Getenv("PERF_GATE") == "" {
		t.Skip("set PERF_GATE=1 to run the latency gate")
	}
	e, err := Compile(rules200(t), Options{HashKey: []byte("k")})
	if err != nil {
		t.Fatal(err)
	}
	const target = 10 * time.Microsecond
	for _, mix := range []struct {
		name  string
		dirty int
	}{{"clean", 0}, {"5pct-dirty", 20}, {"all-dirty", 1}} {
		vals := corpus(2000, mix.dirty)
		for _, v := range vals[:200] { // warm pools and caches
			e.Redact(v, ScopeLogBody, nil)
		}
		// Three trials; gate on the median p99 so one disturbed trial (another process on the
		// machine) cannot fail the gate on its own.
		var p50s, p99s []time.Duration
		for range 3 {
			lat := make([]time.Duration, 0, 50*len(vals))
			for range 50 {
				for _, v := range vals {
					start := time.Now()
					e.Redact(v, ScopeLogBody, nil)
					lat = append(lat, time.Since(start))
				}
			}
			slices.Sort(lat)
			p50s, p99s = append(p50s, lat[len(lat)/2]), append(p99s, lat[len(lat)*99/100])
		}
		slices.Sort(p50s)
		slices.Sort(p99s)
		p50, p99 := p50s[1], p99s[1]
		t.Logf("%-10s 3 trials x %d: median p50=%v median p99=%v (p99 range %v..%v)", mix.name, 50*len(vals), p50, p99, p99s[0], p99s[2])
		if mix.name != "all-dirty" && p99 > target {
			t.Errorf("%s: p99 %v exceeds NFR-PERF-03 target %v", mix.name, p99, target)
		}
	}
}
