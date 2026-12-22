package patternengine

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"

	"github.com/moolivkkr/opentelemetry-custom/internal/patternengine/rulepacks"
)

func defaultEngine(t testing.TB, opts Options) *Engine {
	t.Helper()
	p, err := ParseRulePack(rulepacks.Default)
	if err != nil {
		t.Fatal(err)
	}
	e, err := Compile([]*RulePack{p}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func packOf(rules ...RuleSpec) []*RulePack {
	return []*RulePack{{Name: "t", Version: "1", Rules: rules}}
}

func TestRequiredLiterals(t *testing.T) {
	cases := []struct {
		re         string
		want       []string // nil = no literal filter
		foldUnsafe bool
	}{
		{`AKIA[0-9A-Z]{16}`, []string{"akia"}, false},
		{`\bgh[pousr]_[A-Za-z0-9]{36}`, []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}, false},
		{`(?i)password\s*=`, []string{"password"}, true},
		{`(?i)token=`, []string{"token="}, true},
		{`(?i)bearer`, []string{"bearer"}, false},
		{`(?:AKIA|ASIA)[A-Z]{16}`, []string{"akia", "asia"}, false},
		{`foo|bar`, []string{"foo", "bar"}, false},
		{`foo|[0-9]+`, nil, false},
		{`x?abc`, []string{"abc"}, false},
		{`(?:abc)*d`, []string{"d"}, false},
		{`(?:abcd){2}`, []string{"abcd"}, false},
		{`[0-9]{3}-[0-9]{2}`, []string{"-"}, false},
		{`[0-9]{16}`, nil, false},
		{`(?i)straße`, nil, false}, // folded non-ASCII literal cannot be matched byte-wise
		{`(?i)client[_-]?secret\s*=`, []string{"client_secret", "client-secret", "clientsecret"}, true},
		{`api[_-]?key`, []string{"api_key", "api-key", "apikey"}, false},
		{`\bAKIA[0-9]`, []string{"akia"}, false}, // [0-9] is above the 8-rune expansion limit
	}
	for _, c := range cases {
		ast, err := syntax.Parse(c.re, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		got, unsafe, ok := requiredLiterals(ast)
		if !ok {
			got = nil
		}
		slices.Sort(got)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) || unsafe != c.foldUnsafe {
			t.Errorf("%s: got %q unsafe=%v, want %q unsafe=%v", c.re, got, unsafe, want, c.foldUnsafe)
		}
	}
}

func TestPrefilterKinds(t *testing.T) {
	e := defaultEngine(t, Options{})
	kinds := map[filterKind][]string{}
	var runs []string
	for _, r := range e.rules {
		kinds[r.pf.kind] = append(kinds[r.pf.kind], r.id)
		if r.pf.hasRun {
			runs = append(runs, r.id)
		}
	}
	t.Logf("literal-filtered: %d, class-filtered: %v, run-filtered: %v, unfiltered: %v",
		len(kinds[filterLiteral]), kinds[filterClass], runs, kinds[filterNone])
	for _, id := range append(kinds[filterNone], kinds[filterClass]...) {
		if !slices.Contains(runs, id) {
			t.Errorf("rule %s has no literal or run filter, so its regex runs on most values", id)
		}
	}
}

func TestRunAlphabet(t *testing.T) {
	cases := []struct {
		re     string
		ok     bool
		minLen int
		in     string // bytes that must be in the alphabet
	}{
		{`\b(?:[0-9][ -]?){12,18}[0-9]\b`, true, 13, "0123456789 -"},
		{`[A-Z]{2}[0-9]{2}`, true, 4, "AZ09"},
		{`(?i)ab`, true, 2, "aAbB"},
		{`a.b`, false, 3, ""},
		{`(?s)a[\s\S]b`, true, 3, "ab \n"},
		{`(?i)[a-z]{4}`, true, 4, "azAZ\xc5\xbf\xe2\x84\xaa"}, // ſ and K, exact bytes
	}
	for _, c := range cases {
		ast, _ := syntax.Parse(c.re, syntax.Perl)
		set, _, ok := runAlphabet(ast)
		if ok != c.ok || minLen(ast) != c.minLen {
			t.Errorf("%s: ok=%v minLen=%d", c.re, ok, minLen(ast))
			continue
		}
		for i := 0; i < len(c.in); i++ {
			if set[c.in[i]>>6]&(1<<(c.in[i]&63)) == 0 {
				t.Errorf("%s: alphabet misses %q", c.re, c.in[i])
			}
		}
	}
}

func TestACMatcher(t *testing.T) {
	m := newACMatcher([]string{"he", "she", "his", "hers", "akia"}, []uint16{0, 1, 2, 3, 4})
	cases := map[string][]int{
		"ushers":         {0, 1, 3},
		"HIS":            {2},
		"x AKIA y":       {4},
		"nothing at all": nil,
		"hé she":         {1, 0},
		"":               nil,
		"aKiAhersheHIS!": {0, 1, 2, 3, 4},
	}
	for in, want := range cases {
		cand := make([]uint64, 1)
		m.scan(in, cand)
		var got []int
		for i := range 5 {
			if cand[0]&(1<<i) != 0 {
				got = append(got, i)
			}
		}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%q: got %v want %v", in, got, want)
		}
	}
}

func TestValidators(t *testing.T) {
	cases := []struct {
		name string
		v    validator
		in   string
		want bool
	}{
		{"luhn ok", luhnValid, "79927398713", true},
		{"luhn bad", luhnValid, "79927398710", false},
		{"visa", cardValid, "4111 1111 1111 1111", true},
		{"mastercard", cardValid, "5555-5555-5555-4444", true},
		{"amex", cardValid, "378282246310005", true},
		{"luhn-valid timestamp is not a card", cardValid, "1700000000000000008", false},
		{"bad luhn card", cardValid, "4111111111111112", false},
		{"iban gb", ibanValid, "GB82 WEST 1234 5698 7654 32", true},
		{"iban de", ibanValid, "DE89370400440532013000", true},
		{"iban bad check", ibanValid, "GB83WEST12345698765432", false},
		{"ssn ok", ssnValid, "123-45-6789", true},
		{"ssn area 666", ssnValid, "666-45-6789", false},
		{"ssn group 00", ssnValid, "123-00-6789", false},
		{"ssn serial 0000", ssnValid, "123-45-0000", false},
	}
	for _, c := range cases {
		if got := c.v(c.in); got != c.want {
			t.Errorf("%s: %q = %v, want %v", c.name, c.in, got, c.want)
		}
	}
	if h := shannonEntropy("aaaa"); h != 0 {
		t.Errorf("entropy(aaaa) = %v", h)
	}
	if h := shannonEntropy("abcd"); h != 2 {
		t.Errorf("entropy(abcd) = %v", h)
	}
}

func TestRedactBasics(t *testing.T) {
	e := defaultEngine(t, Options{HashKey: []byte("k")})
	cases := []struct {
		in, want string
	}{
		{"user login ok", "user login ok"},
		{"key=AKIAABCDEFGHIJKLMNOP done", "key=[REDACTED:aws-access-key-id] done"},
		{"docs use AKIAIOSFODNN7EXAMPLE", "docs use AKIAIOSFODNN7EXAMPLE"}, // allow-listed literal
		{`{"password": "hunter2!!"}`, `{"password": "[REDACTED:password-assignment]"}`},
		{"password=xxxxxx", "password=xxxxxx"}, // allow-listed regex
		{"Authorization: Bearer abcdefghijklmnop.qrstuvwx", "Authorization: Bearer [REDACTED:authorization-bearer]"},
		{"db=postgres://app:s3cr3t@db:5432/x", "db=postgres://app:[REDACTED:url-credentials]@db:5432/x"},
		{"card 4111 1111 1111 1111 paid", "card [REDACTED:payment-card] paid"},
		{"ts=1700000000000000008", "ts=1700000000000000008"}, // Luhn-valid but not a card
		{"ssn 123-45-6789 / 666-45-6789", "ssn [REDACTED:us-ssn] / 666-45-6789"},
		{"t1 ghp_" + strings.Repeat("a", 36) + " t2 ghp_" + strings.Repeat("b", 36),
			"t1 [REDACTED:github-token] t2 [REDACTED:github-token]"},
	}
	for _, c := range cases {
		got, changed := e.Redact(c.in, ScopeLogBody, nil)
		if got != c.want {
			t.Errorf("Redact(%q)\n got  %q\n want %q", c.in, got, c.want)
		}
		if changed != (c.in != c.want) {
			t.Errorf("Redact(%q) changed=%v", c.in, changed)
		}
	}
}

func TestHashAction(t *testing.T) {
	e1 := defaultEngine(t, Options{HashKey: []byte("key-1")})
	e2 := defaultEngine(t, Options{HashKey: []byte("key-2")})
	a, _ := e1.Redact("from alice@example.com", ScopeAttributes, nil)
	b, _ := e1.Redact("to alice@example.com", ScopeAttributes, nil)
	c, _ := e2.Redact("from alice@example.com", ScopeAttributes, nil)
	if !strings.HasPrefix(a, "from [HMAC:email:") || strings.Contains(a, "alice") {
		t.Fatalf("unexpected %q", a)
	}
	if strings.TrimPrefix(a, "from ") != strings.TrimPrefix(b, "to ") {
		t.Errorf("same key, same value should hash equal: %q %q", a, b)
	}
	if a == c {
		t.Errorf("different keys must not produce the same hash")
	}
}

type fakeTokenizer struct{ fail bool }

func (f fakeTokenizer) Tokenize(id, class, v string) (string, error) {
	if f.fail {
		return "", errors.New("kms down")
	}
	return "tok_" + class + "_" + strings.ToUpper(v[:1]), nil
}

func TestTokenizeAction(t *testing.T) {
	rule := RuleSpec{ID: "ssn", Regex: `\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`, Action: "tokenize"}
	if _, err := Compile(packOf(rule), Options{}); err == nil {
		t.Fatal("tokenize without a tokenizer must fail to compile")
	}
	e, err := Compile(packOf(rule), Options{Tokenizer: fakeTokenizer{}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Redact("ssn 123-45-6789", ScopeLogBody, nil); got != "ssn tok_ssn_1" {
		t.Errorf("got %q", got)
	}
	e, _ = Compile(packOf(rule), Options{Tokenizer: fakeTokenizer{fail: true}})
	if got, _ := e.Redact("ssn 123-45-6789", ScopeLogBody, nil); got != "ssn [REDACTED:ssn]" {
		t.Errorf("tokenizer failure must fail closed, got %q", got)
	}
}

func TestScopeAndOverlap(t *testing.T) {
	e, err := Compile(packOf(
		RuleSpec{ID: "short", Regex: `abc`},
		RuleSpec{ID: "long", Regex: `abcdef`},
		RuleSpec{ID: "bodyonly", Regex: `zzz`, Scope: []string{"log_body"}},
	), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Redact("xabcdefx abc", ScopeAttributes, nil); got != "x[REDACTED:long]x [REDACTED:short]" {
		t.Errorf("overlap: got %q", got)
	}
	if got, _ := e.Redact("zzz", ScopeAttributes, nil); got != "zzz" {
		t.Errorf("out-of-scope rule ran: %q", got)
	}
	if got, _ := e.Redact("zzz", ScopeLogBody, nil); got != "[REDACTED:bodyonly]" {
		t.Errorf("in-scope rule did not run: %q", got)
	}
}

// Overlapping matches never leave part of a match in cleartext, and a secret never becomes a
// revealable token: a mask span in an overlap masks the whole overlap.
func TestOverlapPrefersMask(t *testing.T) {
	pii, _ := ParseRulePack(rulepacks.PII)
	cred, _ := ParseRulePack(rulepacks.Credentials)
	e, err := Compile([]*RulePack{pii, cred}, Options{Tokenizer: fakeTokenizer{}})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"dial postgres://svc_app:Sup3rS3cret@db.internal.example.com:5432/app": "dial postgres://svc_app:[REDACTED:url-credentials]:5432/app",
		"password=alice@example.com":           "password=[REDACTED:password-assignment]",
		"secret=hunter2 email bob@example.com": "secret=[REDACTED:password-assignment] email tok_email_B",
	}
	for in, want := range cases {
		if got, _ := e.Redact(in, ScopeLogBody, nil); got != want {
			t.Errorf("Redact(%q)\n got  %q\n want %q", in, got, want)
		}
	}
	// Two tokenize rules whose overlap neither covers: mask the extent rather than tokenize it.
	e, err = Compile(packOf(
		RuleSpec{ID: "a", Class: "a", Regex: `AAA[0-9]+`, Action: "tokenize"},
		RuleSpec{ID: "b", Class: "b", Regex: `[0-9]+BBB`, Action: "tokenize"},
	), Options{Tokenizer: fakeTokenizer{}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Redact("x AAA123BBB y", ScopeLogBody, nil); got != "x [REDACTED:a] y" {
		t.Errorf("got %q", got)
	}
}

func TestStats(t *testing.T) {
	e := defaultEngine(t, Options{})
	st := e.NewStats()
	e.Redact("clean value with nothing", ScopeLogBody, st)
	e.Redact("a 4111111111111111 b 5555555555554444", ScopeLogBody, st)
	idx := slices.Index(e.RuleIDs(), "payment-card")
	if st.Matches[idx] != 2 || st.ValuesHit != 1 {
		t.Errorf("matches=%d valuesHit=%d", st.Matches[idx], st.ValuesHit)
	}
	if st.BytesScanned != uint64(len("clean value with nothing")+len("a 4111111111111111 b 5555555555554444")) {
		t.Errorf("bytes=%d", st.BytesScanned)
	}
}

func TestCompileErrors(t *testing.T) {
	cases := map[string][]*RulePack{
		"empty match":       packOf(RuleSpec{ID: "a", Regex: `x*`}),
		"bad regex":         packOf(RuleSpec{ID: "a", Regex: `(`}),
		"backreference":     packOf(RuleSpec{ID: "a", Regex: `(a)\1`}),
		"duplicate id":      packOf(RuleSpec{ID: "a", Regex: `a`}, RuleSpec{ID: "a", Regex: `b`}),
		"unknown action":    packOf(RuleSpec{ID: "a", Regex: `a`, Action: "drop"}),
		"unknown scope":     packOf(RuleSpec{ID: "a", Regex: `a`, Scope: []string{"body"}}),
		"unknown validator": packOf(RuleSpec{ID: "a", Regex: `a`, Validator: "crc"}),
		"entropy no min":    packOf(RuleSpec{ID: "a", Regex: `a`, Validator: "entropy"}),
		"missing id":        packOf(RuleSpec{Regex: `a`}),
		"pattern too long":  packOf(RuleSpec{ID: "a", Regex: strings.Repeat("a", 5000)}),
		"no rules":          {{Name: "t", Version: "1"}},
	}
	for name, packs := range cases {
		if _, err := Compile(packs, Options{}); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	many := make([]RuleSpec, 11)
	for i := range many {
		many[i] = RuleSpec{ID: fmt.Sprint(i), Regex: "a"}
	}
	if _, err := Compile(packOf(many...), Options{MaxRules: 10}); err == nil {
		t.Error("rule limit not enforced")
	}
	if _, err := ParseRulePack([]byte("name: x\nversion: '1'\nrules:\n  - id: a\n    regx: a\n")); err == nil {
		t.Error("unknown YAML field must be rejected")
	}
}

// TestPrefilterSound is the property the whole design rests on: skipping rules via the prefilter
// must never change the output. It compares against the same engine with the prefilter disabled
// on generated values seeded with secrets, near-misses, case variants and Unicode folds.
func TestPrefilterSound(t *testing.T) {
	e := defaultEngine(t, Options{HashKey: []byte("k")})
	ref := defaultEngine(t, Options{HashKey: []byte("k")})
	ref.noPrefilter = true
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 20000 {
		s := randomValue(rng)
		for _, sc := range []Scope{ScopeAttributes, ScopeLogBody, ScopeSpanName} {
			got, _ := e.Redact(s, sc, nil)
			want, _ := ref.Redact(s, sc, nil)
			if got != want {
				t.Fatalf("case %d scope %d: prefilter changed output\n in   %q\n got  %q\n want %q", i, sc, s, got, want)
			}
		}
	}
}

func FuzzPrefilterSound(f *testing.F) {
	for _, s := range seedFragments {
		f.Add(s)
	}
	e := defaultEngine(f, Options{HashKey: []byte("k")})
	ref := defaultEngine(f, Options{HashKey: []byte("k")})
	ref.noPrefilter = true
	f.Fuzz(func(t *testing.T, s string) {
		got, _ := e.Redact(s, ScopeLogBody, nil)
		want, _ := ref.Redact(s, ScopeLogBody, nil)
		if got != want {
			t.Fatalf("prefilter changed output for %q: %q vs %q", s, got, want)
		}
	})
}

var seedFragments = []string{
	"AKIAABCDEFGHIJKLMNOP", "aws_secret_access_key = " + strings.Repeat("A1/b", 10),
	"ghp_" + strings.Repeat("Z", 36), "xoxb-1234567890-abcdef", "sk_live_" + strings.Repeat("9", 24),
	"AIza" + strings.Repeat("q", 35), "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlMTIz",
	"-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
	"Authorization: Bearer abcdefghijklmnopqrstu", "PASSWORD: Tr0ub4dor&3", "paſſword=topsecretvalue",
	"api_key=Key12345", "Key", "https://bob:pw123@example.com/", "bob@example.com",
	"123-45-6789", "4111-1111-1111-1111", "GB82 WEST 1234 5698 7654 32", "+14155550123",
	"AccountKey=" + strings.Repeat("a", 86) + "==", "hvs.abcdefghijklmnopqrstuvwxyz", "sk-ant-api03-" + strings.Repeat("x", 40),
	"SECRET=abc", "Bearer short", "4111 1111", "ssn=000-12-3456", "éè password = cafécafé",
}

var fillerFragments = []string{
	"GET /api/v1/users/42 200 ", "level=info ", "msg=\"request completed\" ", "duration_ms=12.5 ",
	"trace_id=4bf92f3577b34da6a3ce929d0e0e4736 ", "user_agent=\"Mozilla/5.0\" ", "日本語 ",
	"status=ok ", "count=1234567 ", "ts=2026-10-15T08:00:00Z ", "{\"k\": \"v\"} ", "\n", "  ",
}

func randomValue(rng *rand.Rand) string {
	var b strings.Builder
	for range 1 + rng.IntN(8) {
		switch rng.IntN(4) {
		case 0:
			s := seedFragments[rng.IntN(len(seedFragments))]
			if rng.IntN(3) == 0 {
				s = mutate(rng, s)
			}
			b.WriteString(s)
		default:
			b.WriteString(fillerFragments[rng.IntN(len(fillerFragments))])
		}
	}
	return b.String()
}

func mutate(rng *rand.Rand, s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	i := rng.IntN(len(r))
	switch rng.IntN(4) {
	case 0:
		r = slices.Delete(r, i, i+1)
	case 1:
		alphabet := []rune("aZ09_-=:. \u212A\u017F")
		r[i] = alphabet[rng.IntN(len(alphabet))]
	case 2:
		r = append(r[:i:i], r...)
	default:
		return strings.ToUpper(s)
	}
	return string(r)
}

// Go's (?i) folds s to U+017F and k to U+212A, so "paſſword" matches (?i)password without
// containing the ASCII literal. The prefilter must still let the rule run.
func TestUnicodeFoldBypass(t *testing.T) {
	e := defaultEngine(t, Options{})
	got, _ := e.Redact("paſſword=hunter22", ScopeLogBody, nil)
	if got != "paſſword=[REDACTED:password-assignment]" {
		t.Errorf("got %q", got)
	}
}

// TestPrefilterSound200 repeats the differential check with the 200-rule benchmark set on the
// benchmark corpus, so windowing is exercised on every run alphabet in that set.
func TestPrefilterSound200(t *testing.T) {
	e, err := Compile(rules200(t), Options{HashKey: []byte("k")})
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := Compile(rules200(t), Options{HashKey: []byte("k")})
	ref.noPrefilter = true
	rng := rand.New(rand.NewPCG(5, 6))
	vals := corpus(300, 3)
	for range 300 {
		vals = append(vals, randomValue(rng))
	}
	for i, v := range vals {
		got, _ := e.Redact(v, ScopeLogBody, nil)
		want, _ := ref.Redact(v, ScopeLogBody, nil)
		if got != want {
			t.Fatalf("value %d: prefilter changed output\n in   %q\n got  %q\n want %q", i, v, got, want)
		}
	}
}

func TestProtectedSpans(t *testing.T) {
	protect := regexp.MustCompile(`tok:[a-z]+:[A-Za-z0-9_-]+`)
	e, err := Compile(packOf(
		RuleSpec{ID: "card", Regex: `\b[0-9]{16}\b`, Class: "card", Action: "tokenize"},
		RuleSpec{ID: "digits", Regex: `\b[0-9]{5}\b`},
	), Options{Protect: protect, Tokenizer: fakeTokenizer{}})
	if err != nil {
		t.Fatal(err)
	}
	in := "keep tok:card:AAAA1234567890123456 but mask 98765 and tokenize 4111111111111111"
	want := "keep tok:card:AAAA1234567890123456 but mask [REDACTED:digits] and tokenize tok_card_4"
	if got, _ := e.Redact(in, ScopeLogBody, nil); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if _, err := Compile(packOf(RuleSpec{ID: "x", Regex: "a", Class: "Bad Class"}), Options{}); err == nil {
		t.Error("invalid class accepted")
	}
}

func TestPIIPackCompiles(t *testing.T) {
	p, err := ParseRulePack(rulepacks.PII)
	if err != nil {
		t.Fatal(err)
	}
	e, err := Compile([]*RulePack{p}, Options{Tokenizer: fakeTokenizer{}})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := e.Redact("card 4111 1111 1111 1111 mail bob@example.com", ScopeLogBody, nil)
	if got != "card tok_card_4 mail tok_email_B" {
		t.Errorf("got %q", got)
	}
}

// A valid card next to other digits must still be found: either the grouping-aware card regex
// keeps the neighbour out, or the validator-rejection retry finds the card inside the rejected
// candidate.
func TestCardNextToDigits(t *testing.T) {
	e := defaultEngine(t, Options{})
	cases := map[string]string{
		"qty 42 4111 1111 1111 1111 ok":    "qty 42 [REDACTED:payment-card] ok",
		"year 2024 4111 1111 1111 1111":    "year 2024 [REDACTED:payment-card]",
		"ids 1234-4111-1111-1111-1111":     "ids 1234-[REDACTED:payment-card]",
		"7 3782 822463 10005 amex":         "7 [REDACTED:payment-card] amex",
		"x4111111111111111 glued, no card": "x4111111111111111 glued, no card",
	}
	for in, want := range cases {
		if got, _ := e.Redact(in, ScopeLogBody, nil); got != want {
			t.Errorf("Redact(%q)\n got  %q\n want %q", in, got, want)
		}
	}
}

// The credentials pack must stay identical to the credential rules of the default pack.
func TestCredentialsPackMatchesDefault(t *testing.T) {
	def, err := ParseRulePack(rulepacks.Default)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := ParseRulePack(rulepacks.Credentials)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]RuleSpec{}
	for _, r := range def.Rules {
		byID[r.ID] = r
	}
	for _, r := range cred.Rules {
		d, ok := byID[r.ID]
		if !ok || d.Regex != r.Regex || d.Validator != r.Validator {
			t.Errorf("credentials rule %s differs from default.yaml", r.ID)
		}
		if r.Action != "" && r.Action != "mask" {
			t.Errorf("credentials rule %s must mask, has action %q", r.ID, r.Action)
		}
	}
	if len(cred.Rules) != 23 || len(cred.Allow) != len(def.Allow) {
		t.Errorf("credentials pack: %d rules, %d allow entries", len(cred.Rules), len(cred.Allow))
	}
	if _, err := Compile([]*RulePack{cred}, Options{}); err != nil {
		t.Fatal(err)
	}
}
