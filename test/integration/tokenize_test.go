package integration

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// contexts embed one value the way it shows up in real logs.
var contexts = []string{
	"%s",
	"value %s end",
	`{"field":"%s"}`,
	`{"nested":{"list":["a","%s","b"]}}`,
	"start\n%s\nend",
	"key=%s;next=1",
	"(%s)",
	"<td>%s</td>",
	"prefix: %s.",
	"日本語 %s ✅",
	"%s, %s", // the same value twice in one message
}

// TestGoldenCorpus: every positive in every context becomes exactly the expected number of
// tokens of its class and reveals to the exact original; no negative is ever tokenized.
func TestGoldenCorpus(t *testing.T) {
	g := loadGolden(t)
	z := newTokenizer(t)
	type pending struct {
		class, value, out string
		want               int
	}
	var all []pending
	for class, values := range g.Positives {
		for _, v := range values {
			for _, c := range contexts {
				n := strings.Count(c, "%s")
				in := fmt.Sprintf(c, repeat(v, n)...)
				all = append(all, pending{class, v, z.tokenize(in), n})
			}
		}
	}
	z.flush(t)

	tp, fn := 0, 0
	for _, p := range all {
		if strings.Contains(p.out, p.value) {
			t.Errorf("%s %q survived in cleartext: %q", p.class, p.value, p.out)
		}
		_, got := z.reconstruct(t, p.out)
		ok := len(got) == p.want
		for _, r := range got {
			ok = ok && r.class == p.class && r.value == p.value
		}
		if ok {
			tp += p.want
		} else {
			fn += p.want
			t.Errorf("%s %q: revealed %v from %q", p.class, p.value, got, p.out)
		}
	}

	fp := 0
	for _, v := range g.Negatives {
		for _, c := range contexts {
			in := fmt.Sprintf(c, repeat(v, strings.Count(c, "%s"))...)
			if out := z.tokenize(in); out != in {
				fp++
				t.Errorf("negative %q tokenized: %q", v, out)
			}
		}
	}
	t.Logf("golden corpus: %d positives (recall %.3f), %d negative probes, %d false positives",
		tp+fn, float64(tp)/float64(tp+fn), len(g.Negatives)*len(contexts), fp)
}

func repeat(v string, n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = v
	}
	return out
}

// TestLongMessages: large values with hundreds of PII values at random positions. Every planted
// value is tokenized in order, reveals exactly, and the whole message reconstructs byte for byte.
func TestLongMessages(t *testing.T) {
	g := loadGolden(t)
	cases := []struct {
		size, pii int
	}{
		{1 << 10, 1},
		{4 << 10, 10},
		{64 << 10, 200},
		{256 << 10, 500},
		{1 << 20, 1500},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%dKiB-%dpii", c.size>>10, c.pii), func(t *testing.T) {
			z := newTokenizer(t)
			rng := rand.New(rand.NewPCG(uint64(c.size), uint64(c.pii)))
			msg, plants := genMessage(rng, g, c.size, c.pii)
			out := z.tokenize(msg)
			z.flush(t)
			assertRoundTrip(t, z, msg, out, plants)
		})
	}
}

// TestManyPIIDensely: PII back to back with minimal separators, the hardest case for overlap
// resolution and windowing.
func TestManyPIIDensely(t *testing.T) {
	g := loadGolden(t)
	z := newTokenizer(t)
	var sb strings.Builder
	var plants []plant
	for i := range 400 {
		class := classes[i%len(classes)]
		v := g.Positives[class][i%len(g.Positives[class])]
		sb.WriteString(v)
		sb.WriteString(separators[i%len(separators)])
		plants = append(plants, plant{class, v})
	}
	msg := sb.String()
	out := z.tokenize(msg)
	z.flush(t)
	assertRoundTrip(t, z, msg, out, plants)
}

func assertRoundTrip(t *testing.T, z *tokenizer, msg, out string, plants []plant) {
	t.Helper()
	for _, p := range plants {
		if strings.Contains(out, p.value) {
			t.Fatalf("%s %q survived in cleartext", p.class, p.value)
		}
	}
	back, got := z.reconstruct(t, out)
	if len(got) != len(plants) {
		t.Fatalf("revealed %d values, planted %d", len(got), len(plants))
	}
	for i, p := range plants {
		if got[i].class != p.class || got[i].value != p.value {
			t.Fatalf("value %d: revealed %s %q, planted %s %q", i, got[i].class, got[i].value, p.class, p.value)
		}
	}
	if back != msg {
		t.Fatalf("reconstruction differs from original (len %d vs %d)", len(back), len(msg))
	}
}

// TestRoundTripProperty: for thousands of random messages, revealing every token reproduces the
// original exactly and no planted value is left in cleartext. Messages include pre-existing
// token-shaped text, which must pass through unchanged.
func TestRoundTripProperty(t *testing.T) {
	g := loadGolden(t)
	z := newTokenizer(t)
	rng := rand.New(rand.NewPCG(42, 42))
	fake := "tok:card:v1:AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBB.CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC~"
	type sample struct {
		msg, out string
		plants   []plant
	}
	n := 3000
	if testing.Short() {
		n = 300
	}
	samples := make([]sample, n)
	for i := range samples {
		msg, plants := genMessage(rng, g, 64+rng.IntN(4096), rng.IntN(12))
		if i%7 == 0 {
			msg += " prior " + fake
		}
		samples[i] = sample{msg, z.tokenize(msg), plants}
	}
	z.flush(t)
	for i, s := range samples {
		if i%7 == 0 && !strings.Contains(s.out, fake) {
			t.Fatalf("sample %d: pre-existing token was altered", i)
		}
		assertRoundTrip(t, z, s.msg, s.out, s.plants)
	}
}

// TestDeterministicIndex: equal values (in any spelling the class normalizes) share an index
// across messages; different values do not.
func TestDeterministicIndex(t *testing.T) {
	z := newTokenizer(t)
	index := func(s string) string {
		toks := tokencrypto.TokenRegexp.FindAllString(z.tokenize(s), -1)
		if len(toks) != 1 {
			t.Fatalf("%q: %d tokens", s, len(toks))
		}
		p, _ := tokencrypto.Parse(toks[0])
		return p.Index
	}
	same := [][]string{
		{"card 4111 1111 1111 1111", "x 4111-1111-1111-1111 y", "4111111111111111"},
		{"mail Alice.Smith@Example.com", "alice.smith@example.com!"},
		{"GB82 WEST 1234 5698 7654 32", "GB82WEST12345698765432"},
	}
	seen := map[string]bool{}
	for _, group := range same {
		first := index(group[0])
		for _, s := range group[1:] {
			if got := index(s); got != first {
				t.Errorf("%q and %q should share an index", group[0], s)
			}
		}
		if seen[first] {
			t.Errorf("different values share index %s", first)
		}
		seen[first] = true
	}
}

// FuzzRoundTrip: arbitrary input must reconstruct exactly after tokenize + reveal.
func FuzzRoundTrip(f *testing.F) {
	g := loadGolden(f)
	for _, vs := range g.Positives {
		for _, v := range vs {
			f.Add("x " + v + " y")
		}
	}
	for _, v := range g.Negatives {
		f.Add(v)
	}
	z := newTokenizer(f)
	z.sealer.Start()
	f.Fuzz(func(t *testing.T, s string) {
		out := z.tokenize(s)
		if err := z.sealer.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		z.sealer.Start()
		if back, _ := z.reconstruct(t, out); back != s {
			t.Fatalf("round trip failed:\n in  %q\n out %q\n back %q", s, out, back)
		}
	})
}
