// Package integration holds exhaustive cross-component tests for tokenization and redaction:
// golden corpus precision/recall, long messages, many PII values per message, PII spread across
// records, and the round-trip property reveal(tokenize(x)) == x.
package integration

import (
	"context"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
	"github.com/moolivkkr/opentelemetry-custom/internal/patternengine/rulepacks"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

var classes = []string{"card", "ssn", "email", "iban", "phone"}

type golden struct {
	Positives map[string][]string `yaml:"positives"`
	Negatives []string            `yaml:"negatives"`
}

func loadGolden(t testing.TB) *golden {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "pii-golden.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := yaml.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	return &g
}

// keys is an in-memory key provider + registry with the matching opener: the whole two-way
// path without I/O.
type keys struct {
	agent  map[string]*tokencrypto.ClassKeys
	opener *tokencrypto.Opener
	mu     sync.Mutex
	reg    map[string]tokencrypto.WrappedDEK
}

func newKeys(t testing.TB) *keys {
	t.Helper()
	a, s, err := tokencrypto.GenerateKeysets(classes, 1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ap, sp := filepath.Join(dir, "a.json"), filepath.Join(dir, "s.json")
	if err := tokencrypto.WriteJSON(ap, a); err != nil {
		t.Fatal(err)
	}
	if err := tokencrypto.WriteJSON(sp, s); err != nil {
		t.Fatal(err)
	}
	agent, err := tokencrypto.LoadAgentKeys(ap)
	if err != nil {
		t.Fatal(err)
	}
	op, err := tokencrypto.LoadServiceKeys(sp)
	if err != nil {
		t.Fatal(err)
	}
	return &keys{agent: agent, opener: op, reg: map[string]tokencrypto.WrappedDEK{}}
}

func (k *keys) ClassKeys(_ context.Context, c string) (*tokencrypto.ClassKeys, error) {
	return k.agent[c], nil
}

func (k *keys) RegisterDEK(_ context.Context, w tokencrypto.WrappedDEK) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reg[w.ID] = w
	return nil
}

func (k *keys) lookup(id string) (tokencrypto.WrappedDEK, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	w, ok := k.reg[id]
	return w, ok
}

// tokenizer bundles a PII engine, its sealer and the opener.
type tokenizer struct {
	keys   *keys
	sealer *tokencrypto.Sealer
	eng    *engine.Engine
}

func newTokenizer(t testing.TB) *tokenizer {
	t.Helper()
	k := newKeys(t)
	s := tokencrypto.NewSealer(k, "test-host", time.Hour)
	p, err := engine.ParseRulePack(rulepacks.PII)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.Compile([]*engine.RulePack{p}, engine.Options{Tokenizer: s, Protect: tokencrypto.TokenRegexp})
	if err != nil {
		t.Fatal(err)
	}
	return &tokenizer{keys: k, sealer: s, eng: e}
}

func (z *tokenizer) tokenize(s string) string {
	out, _ := z.eng.Redact(s, engine.ScopeLogBody, nil)
	return out
}

// flush registers pending data keys so tokens can be revealed.
func (z *tokenizer) flush(t testing.TB) {
	z.sealer.Start()
	if err := z.sealer.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

type revealed struct {
	class, value string
}

// reconstruct replaces every revealable token in s with its original value; tokens that do not
// reveal (e.g. token-shaped text that was already in the input) are left as they are.
func (z *tokenizer) reconstruct(t testing.TB, s string) (string, []revealed) {
	t.Helper()
	var out strings.Builder
	var got []revealed
	prev := 0
	for _, loc := range tokencrypto.TokenRegexp.FindAllStringIndex(s, -1) {
		tok := s[loc[0]:loc[1]]
		v, p, err := z.keys.opener.Reveal(tok, z.keys.lookup)
		if err != nil {
			continue
		}
		out.WriteString(s[prev:loc[0]])
		out.WriteString(v)
		got = append(got, revealed{p.Class, v})
		prev = loc[1]
	}
	out.WriteString(s[prev:])
	return out.String(), got
}

// --- message generation ---------------------------------------------------------------------

// filler is realistic log text that must never be tokenized, including near-miss values.
var filler = []string{
	`{"ts":"2026-10-15T08:00:00.123Z","level":"info","service":"checkout"}`,
	`trace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id=00f067aa0ba902b7`,
	`GET /api/v2/orders/550e8400-e29b-41d4-a716-446655440000/items 200 12.5ms`,
	`user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15"`,
	`received_at_ms=1760515212345 retry=3 cache=hit inventory=42`,
	`注文が完了しました ✅ — paiement accepté, straße 12`,
	"multi-line\n\tstack: at com.example.Checkout.pay(Checkout.java:118)\n",
	`client 192.168.10.200 tz +05:30 build v1.27.1 order 12345678`,
	`rejected card 4111 1111 1111 1112 (luhn), ssn 000-12-3456, mail user@localhost`,
	`ref GB83 WEST 1234 5698 7654 32 invalid; epoch 1700000000000000008`,
	`SELECT id, sku FROM order_items WHERE order_id = $1 LIMIT 100;`,
	`"amount": 129.99, "currency": "EUR", "items": [1, 2, 3]`,
}

// separators surround planted values; all create a word boundary and none extend a match.
var separators = []string{" ", "\n", "\t", `"`, "'", "(", ")", ", ", "; ", "=", ": ", "<", ">", "[", "]", "|"}

type plant struct {
	class, value string
}

// genMessage builds a message of at least minLen bytes with nPII planted values at random
// positions, and returns the values in order of appearance.
func genMessage(rng *rand.Rand, g *golden, minLen, nPII int) (string, []plant) {
	var sb strings.Builder
	var plants []plant
	// Decide, for each filler step, whether a PII value follows it.
	steps := max(nPII, minLen/60+1)
	piiAt := map[int]bool{}
	for len(piiAt) < nPII {
		piiAt[rng.IntN(steps)] = true
	}
	for i := 0; i < steps || sb.Len() < minLen; i++ {
		sb.WriteString(filler[rng.IntN(len(filler))])
		sb.WriteString(separators[rng.IntN(len(separators))])
		if piiAt[i] {
			class := classes[rng.IntN(len(classes))]
			v := g.Positives[class][rng.IntN(len(g.Positives[class]))]
			sb.WriteString(v)
			sb.WriteString(separators[rng.IntN(len(separators))])
			plants = append(plants, plant{class, v})
		}
	}
	return sb.String(), plants
}
