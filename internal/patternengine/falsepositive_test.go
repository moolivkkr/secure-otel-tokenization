package patternengine

import (
	"strings"
	"testing"

	"github.com/moolivkkr/opentelemetry-custom/internal/patternengine/rulepacks"
)

func compileFPTest(t *testing.T, packs ...*RulePack) *Engine {
	t.Helper()
	e, err := Compile(packs, Options{Tokenizer: fakeTokenizer{}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func expectRedact(t *testing.T, e *Engine, cases map[string]string) {
	t.Helper()
	for in, want := range cases {
		if got, _ := e.Redact(in, ScopeLogBody, nil); got != want {
			t.Errorf("Redact(%q)\n got  %q\n want %q", in, got, want)
		}
	}
}

// Loose composer-style patterns (no \b) partially match an AWS account ID. The PII pack's ARN
// suppression applies to them by class; whole_word_only stops the partial match anywhere.
func TestARNAccountIDNotTokenized(t *testing.T) {
	pii, err := ParseRulePack(rulepacks.PII)
	if err != nil {
		t.Fatal(err)
	}
	loose := &RulePack{Name: "loose", Version: "1", Rules: []RuleSpec{
		{ID: "ssn-nodash", Class: "ssn", Regex: `[0-8][0-9]{2}-?[0-9]{2}-?[0-9]{4}`, Validator: "us_ssn", Action: "tokenize"},
		{ID: "us-phone", Class: "phone", Regex: `\(?[2-9][0-9]{2}\)?[-. ]?[0-9]{3}[-. ]?[0-9]{4}`, Action: "tokenize"},
		{ID: "acct", Class: "account_number", Regex: `[0-9]{10,12}`, Action: "tokenize"},
	}}
	e := compileFPTest(t, pii, loose)
	expectRedact(t, e, map[string]string{
		"assumed arn:aws:iam::123456789012:role/deploy":      "assumed arn:aws:iam::123456789012:role/deploy",
		"arn:aws:lambda:us-east-1:210987654321:function:pay": "arn:aws:lambda:us-east-1:210987654321:function:pay",
		"arn:aws-us-gov:s3:::bucket ssn 123-45-6789":         "arn:aws-us-gov:s3:::bucket ssn tok_ssn_1",
		// The session name of an assumed-role ARN is PII and is still tokenized.
		"arn:aws:sts::123456789012:assumed-role/admin/alice@example.com": "arn:aws:sts::123456789012:assumed-role/admin/tok_email_A",
	})
	// Outside an ARN the loose patterns still match a longer number: whole_word_only fixes partial
	// matches, and the acct rule is meant to match there.
	if got, _ := e.Redact("account 123456789012", ScopeLogBody, nil); got == "account 123456789012" {
		t.Fatalf("expected the loose pattern to over-match without whole_word_only, got %q", got)
	}
	for i := range loose.Rules {
		loose.Rules[i].WholeWordOnly = true
	}
	e = compileFPTest(t, pii, loose)
	expectRedact(t, e, map[string]string{
		"account 123456789012":          "account tok_account_number_1",
		"ssn 123456789 on file":         "ssn tok_ssn_1 on file",
		"call (212) 555-0142 today":     "call tok_phone_( today",
		"ids:123456789,2125550142-done": "ids:tok_ssn_1,tok_phone_2-done",
	})
}

func TestIgnoreAndTextFilters(t *testing.T) {
	e := compileFPTest(t, fpPack(
		RuleSpec{ID: "ssn", Regex: `\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`, Action: "tokenize",
			IgnoreExpressions:  []string{`^000-`},
			ExcludeExpressions: []string{`-0000$`}},
		RuleSpec{ID: "emp", Regex: `\b[A-Z]{3}[0-9]{6}\b`, Action: "tokenize",
			MatchStartsWith: []string{"EMP", "CTR"}, MatchNotContains: []string{"999"}},
	))
	expectRedact(t, e, map[string]string{
		"a 123-45-6789 b 000-12-3456 c 123-45-0000": "a tok_ssn_1 b 000-12-3456 c 123-45-0000",
		"EMP123456 CTR654321 ABC123456 EMP199900":   "tok_emp_E tok_emp_C ABC123456 EMP199900",
	})
}

func TestSuppressionRules(t *testing.T) {
	pack := &RulePack{Name: "s", Version: "1",
		Rules: []RuleSpec{
			{ID: "phone", Regex: `\b[2-9][0-9]{9}\b`, Action: "tokenize", SuppressionRefs: []string{"phone-fp"}},
			{ID: "num", Regex: `\b[0-9]{6}\b`, Action: "tokenize"},
		},
		Suppressions: []SuppressionSpec{
			{ID: "phone-fp", PrefixPatterns: []string{`(?i)(order|invoice)[\s#:]*$`},
				SuffixPatterns: []string{`^(?i)\s*\(fax\)`}, KnownFPValues: []string{"5550100000"}},
			{ID: "kw", AppliesToEntityTypes: []string{"num"}, SuppressKeywords: []string{"zip", "Tel:"}},
		},
	}
	e := compileFPTest(t, pack)
	expectRedact(t, e, map[string]string{
		"call 2125550142 now":       "call tok_phone_2 now",
		"order #2125550142 shipped": "order #2125550142 shipped",
		"invoice: 2125550142":       "invoice: 2125550142",
		"order placed; call 2125550142 with any questions about it": "order placed; call tok_phone_2 with any questions about it",
		"2125550142 (fax)":     "2125550142 (fax)",
		"test line 5550100000": "test line 5550100000",
		"zip 902101 code":      "zip 902101 code",
		"tel: 902101":          "tel: 902101",
		"hotel: 902101":        "hotel: tok_num_9", // whole_word keyword match by default
	})
	pack.Suppressions[1].KeywordMatch = "substring"
	expectRedact(t, compileFPTest(t, pack), map[string]string{"hotel: 902101": "hotel: 902101"})
}

func TestStructuralSuppression(t *testing.T) {
	e := compileFPTest(t, &RulePack{Name: "s", Version: "1",
		Rules:        []RuleSpec{{ID: "num", Regex: `\b[0-9]{9}\b`, Action: "tokenize"}},
		Suppressions: []SuppressionSpec{{ID: "struct", SuppressInURL: true, SuppressInFilePath: true}},
	})
	expectRedact(t, e, map[string]string{
		"GET https://api.example.com/orders/123456789?x=1": "GET https://api.example.com/orders/123456789?x=1",
		"open /var/log/app/123456789.log":                  "open /var/log/app/123456789.log",
		`read "C:\data\123456789.csv"`:                     `read "C:\data\123456789.csv"`,
		"id 123456789 then https://example.com/":           "id tok_num_1 then https://example.com/",
	})
}

func TestProximity(t *testing.T) {
	rule := RuleSpec{ID: "ssn", Regex: `\b[0-9]{9}\b`, Validator: "us_ssn", Action: "tokenize",
		Proximity: &ProximitySpec{ContextKeywords: []string{"ssn", "social security"}, ContextRequired: true,
			DistanceChars: 20, NegativeKeywords: []string{"routing"}, NegativeDistance: 30}}
	e := compileFPTest(t, fpPack(rule))
	expectRedact(t, e, map[string]string{
		"ssn: 123456789":                               "ssn: tok_ssn_1",
		"Social Security 123456789":                    "Social Security tok_ssn_1",
		"123456789 is the SSN":                         "tok_ssn_1 is the SSN",
		"ref 123456789":                                "ref 123456789",
		"ssn appears here but far away from 123456789": "ssn appears here but far away from 123456789",
		"ssn routing 123456789":                        "ssn routing 123456789",
		"assn 123456789":                               "assn 123456789", // whole_word context match
	})
	rule.Proximity.SearchDirection = "before"
	expectRedact(t, compileFPTest(t, fpPack(rule)), map[string]string{"123456789 is the SSN": "123456789 is the SSN"})
}

// A suppression with no applies_to_entity_types never touches a mask (secret) rule; naming the
// rule explicitly does.
func TestSuppressionNeverSilencesSecretsByDefault(t *testing.T) {
	pack := &RulePack{Name: "s", Version: "1",
		Rules: []RuleSpec{
			{ID: "aws-key", Regex: `\bAKIA[A-Z2-7]{16}\b`},
			{ID: "num", Regex: `\b[0-9]{6}\b`, Action: "tokenize"},
		},
		Suppressions: []SuppressionSpec{{ID: "docs", SuppressKeywords: []string{"example"}}},
	}
	expectRedact(t, compileFPTest(t, pack), map[string]string{
		"example AKIAABCDEFGHIJKLMNOP 123456": "example [REDACTED:aws-key] 123456",
	})
	pack.Suppressions[0].AppliesToEntityTypes = []string{"aws-key"}
	expectRedact(t, compileFPTest(t, pack), map[string]string{
		"example AKIAABCDEFGHIJKLMNOP 123456": "example AKIAABCDEFGHIJKLMNOP tok_num_1",
	})
}

// A candidate rejected by the false-positive checks is retried inside, like a validator
// rejection, so a real value swallowed by a longer rejected candidate is still found.
func TestRetryInsideAfterFPRejection(t *testing.T) {
	e := compileFPTest(t, fpPack(RuleSpec{ID: "num", Regex: `[0-9][0-9 ]{7,}[0-9]`, Action: "tokenize",
		MatchNotContains: []string{"  "}}))
	expectRedact(t, e, map[string]string{"qty 7  123456789 ok": "qty 7  tok_num_1 ok"})
}

func TestSuppressedStats(t *testing.T) {
	e := compileFPTest(t, fpPack(RuleSpec{ID: "num", Regex: `\b[0-9]{6}\b`, Action: "tokenize",
		IgnoreExpressions: []string{`^000`}}))
	st := e.NewStats()
	e.Redact("a 000123 b 123456", ScopeLogBody, st)
	if st.Suppressed[0] != 1 || st.Matches[0] != 1 {
		t.Errorf("suppressed=%d matches=%d", st.Suppressed[0], st.Matches[0])
	}
}

// Composer content maps field for field; fields that cannot be evaluated are rejected.
func TestComposerShapedPack(t *testing.T) {
	src := `
name: composer-import
version: "1"
rules:
  - id: us-ssn-nodash
    class: ssn
    regex: '[0-8][0-9]{8}'
    validator: us_ssn
    action: tokenize
    whole_word_only: true
    exclude_expressions: ['^(?:0{9}|1{9}|2{9})$']
    suppression_refs: [supp_ssn_identifiers]
suppressions:
  - id: supp_ssn_identifiers
    applies_to_entity_types: [ssn]
    prefix_patterns: ['order[\s#:]+$', 'account\s+(?:number|num|no\.?|id)[\s:]*$']
    prefix_distance: 40
    suppress_keywords: [routing number, tracking]
    keyword_distance: 60
    known_fp_values: ['078051120', '219099999']
    suppression_action: disqualify
`
	p, err := ParseRulePack([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	e := compileFPTest(t, p)
	expectRedact(t, e, map[string]string{
		"ssn 123456789":             "ssn tok_ssn_1",
		"order #123456789":          "order #123456789",
		"account number: 123456789": "account number: 123456789",
		"tracking 123456789":        "tracking 123456789",
		"card 078051120":            "card 078051120",
		"ssn 111111111":             "ssn 111111111",
	})
}

func TestFPCompileErrors(t *testing.T) {
	rule := func(mod func(*RuleSpec)) []*RulePack {
		r := RuleSpec{ID: "x", Regex: `[0-9]{4}`, Action: "tokenize"}
		mod(&r)
		return packOf(r)
	}
	supp := func(s SuppressionSpec) []*RulePack {
		return []*RulePack{{Name: "t", Version: "1", Rules: []RuleSpec{{ID: "x", Regex: `[0-9]{4}`, Action: "tokenize"}},
			Suppressions: []SuppressionSpec{s}}}
	}
	cases := map[string][]*RulePack{
		"unknown suppression ref": rule(func(r *RuleSpec) { r.SuppressionRefs = []string{"nope"} }),
		"bad ignore regex":        rule(func(r *RuleSpec) { r.IgnoreExpressions = []string{"("} }),
		"boost-only proximity": rule(func(r *RuleSpec) {
			r.Proximity = &ProximitySpec{ContextKeywords: []string{"ssn"}}
		}),
		"required without keywords": rule(func(r *RuleSpec) { r.Proximity = &ProximitySpec{ContextRequired: true} }),
		"bad direction": rule(func(r *RuleSpec) {
			r.Proximity = &ProximitySpec{ContextKeywords: []string{"a"}, ContextRequired: true, SearchDirection: "up"}
		}),
		"distance too large": rule(func(r *RuleSpec) {
			r.Proximity = &ProximitySpec{ContextKeywords: []string{"a"}, ContextRequired: true, DistanceChars: 1 << 20}
		}),
		"empty keyword":     supp(SuppressionSpec{ID: "s", SuppressKeywords: []string{""}}),
		"no condition":      supp(SuppressionSpec{ID: "s"}),
		"penalize":          supp(SuppressionSpec{ID: "s", SuppressKeywords: []string{"a"}, SuppressionAction: "penalize"}),
		"score penalty":     supp(SuppressionSpec{ID: "s", SuppressKeywords: []string{"a"}, ScorePenalty: 5}),
		"code block":        supp(SuppressionSpec{ID: "s", SuppressKeywords: []string{"a"}, SuppressInCodeBlock: true}),
		"missing id":        supp(SuppressionSpec{SuppressKeywords: []string{"a"}}),
		"bad keyword_match": supp(SuppressionSpec{ID: "s", SuppressKeywords: []string{"a"}, KeywordMatch: "fuzzy"}),
		"bad prefix regex":  supp(SuppressionSpec{ID: "s", PrefixPatterns: []string{"["}}),
	}
	for name, packs := range cases {
		if _, err := Compile(packs, Options{Tokenizer: fakeTokenizer{}}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	dup := supp(SuppressionSpec{ID: "s", SuppressKeywords: []string{"a"}})
	dup = append(dup, &RulePack{Name: "u", Version: "1", Suppressions: []SuppressionSpec{{ID: "s", SuppressKeywords: []string{"b"}}}})
	if _, err := Compile(dup, Options{Tokenizer: fakeTokenizer{}}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate suppression id: %v", err)
	}
}

func fpPack(rules ...RuleSpec) *RulePack { return packOf(rules...)[0] }

func TestContainsAnyFold(t *testing.T) {
	cases := []struct {
		w    string
		lits []string
		want bool
	}{
		{"x ARN:AWS:iam", []string{"arn:aws"}, true},
		{"x arn:aw", []string{"arn:aws"}, false},
		{"aaaaarn:aws", []string{"arn:aws"}, true},
		{"Arn:Aws", []string{"arn:aws"}, true},
		{"no match here", []string{"zzz", "here"}, true},
		{"abc", []string{"abcd"}, false},
		{"#1 tok:x", []string{"tok:"}, true},
		{"a-b-c", []string{"-c"}, true},
		{"", []string{"a"}, false},
	}
	for _, c := range cases {
		if got := containsAnyFold(c.w, c.lits); got != c.want {
			t.Errorf("containsAnyFold(%q, %q) = %v", c.w, c.lits, got)
		}
	}
	// Against the obvious implementation on random input.
	for i := range 2000 {
		w := strings.Repeat("aRn:aWs-", i%5) + strings.Repeat("xA", i%7) + "ar"
		lit := []string{"arn:aws", "xa", "rx"}[i%3]
		if got, want := containsAnyFold(w, []string{lit}), strings.Contains(strings.ToLower(w), lit); got != want {
			t.Fatalf("containsAnyFold(%q, %q) = %v, want %v", w, lit, got, want)
		}
	}
}
