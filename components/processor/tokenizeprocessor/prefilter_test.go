package tokenizeprocessor

import (
	"math/rand/v2"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func filterOf(t testing.TB, expr string) prefilter {
	ast, err := syntax.Parse(expr, syntax.Perl)
	require.NoError(t, err)
	return newPrefilter(ast)
}

func TestPrefilterRulesOut(t *testing.T) {
	for _, c := range []struct {
		expr, s string
		want    bool
	}{
		{`\b(\d{1,3}(?:\.\d{1,3}){3})\b`, "CORP", false},
		{`\b(\d{1,3}(?:\.\d{1,3}){3})\b`, "12345678", false},
		{`\b(\d{1,3}(?:\.\d{1,3}){3})\b`, "1.2.3", false}, // too short
		{`\b(\d{1,3}(?:\.\d{1,3}){3})\b`, "10.2.3.4", true},
		{`(?i)(?:ab:|cd:)(\w+)`, "abcd xyz", false},
		{`(?i)(?:ab:|cd:)(\w+)`, "CD:x", true},
		{`(?i)(k)`, "\u212a", true}, // the Kelvin sign folds to k
		{`(é)`, "e", false},
		{`(a*)`, "", true},
		{`(?:x{0}|y)(z?)`, "", true},
	} {
		p := filterOf(t, c.expr)
		set, ascii := chars(c.s)
		assert.Equal(t, c.want, p.mayMatch(len(c.s), set, ascii), "%s in %q", c.expr, c.s)
	}
}

// The filter never rules out a string the expression matches.
func TestPrefilterProperty(t *testing.T) {
	exprs := []string{
		`\b(\d{1,3}(?:\.\d{1,3}){3})\b`, `(?i)[\\/](?:Users|home)[\\/]([^\\/:"*?<>|\s]+)`, `(?i)\b((?:[0-9a-f]{1,2}[:-]){2,}[0-9a-f]{1,2})\b`,
		`(?i)(?:-u|--user)[ =]?([a-z]+)`, `(a|b.|[^a-z]c)`, `(?s)(.a.)`, `(?i)(ks|sk)`, `(x+y*|z?1)`, `^(?:a(?:b|c)|d(?:e|f)){2,3}([.])$`, `([^\x00-\x{10FFFF}]|b)`, `(?i)(ſ|k)=`, `(\pL\d)`, `()`,
	}
	atoms := []string{"a", "b", "c", "d", "e", "f", "K", "s", "S", "x", "y", "z", "1", "10", ".", ":", "-", " ", "=", "/", `\`, "\n", "Users", "home", "--user", "\u212a", "ſ", "é", "\xff"}
	rnd := rand.New(rand.NewPCG(1, 2))
	matched := 0
	for _, e := range exprs {
		re, p := regexp.MustCompile(e), filterOf(t, e)
		for range 20000 {
			var b strings.Builder
			for range rnd.IntN(10) {
				b.WriteString(atoms[rnd.IntN(len(atoms))])
			}
			s := b.String()
			if !re.MatchString(s) {
				continue
			}
			matched++
			set, ascii := chars(s)
			if !p.mayMatch(len(s), set, ascii) {
				t.Fatalf("%s matches %q but was ruled out by %+v", e, s, p)
			}
		}
	}
	require.Greater(t, matched, 10000)
}
