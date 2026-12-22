package tokenizeprocessor // import "github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"

import (
	"regexp/syntax"
	"slices"
	"unicode"
	"unicode/utf8"
)

// charSet is a set of ASCII characters.
type charSet [2]uint64

func (c *charSet) add(b byte)             { c[b>>6] |= 1 << (b & 63) }
func (c charSet) or(d charSet) charSet    { return charSet{c[0] | d[0], c[1] | d[1]} }
func (c charSet) meets(d charSet) bool    { return c[0]&d[0]|c[1]&d[1] != 0 }
func (c charSet) contains(d charSet) bool { return d[0]&^c[0]|d[1]&^c[1] == 0 }
func (c charSet) size() (n int) {
	for b := byte(0); b < utf8.RuneSelf; b++ {
		if c[b>>6]>>(b&63)&1 != 0 {
			n++
		}
	}
	return n
}

// prefilter is what a string needs so that an expression can match in it: a length, and one
// character of every set. It only saves regex runs: it may say yes for a string without a match,
// never no for one with a match.
type prefilter struct {
	minLen int // in characters, so also a lower bound in bytes
	sets   []charSet
}

// maxSets bounds the sets kept per expression. Dropping one is safe: the check gets weaker.
const maxSets = 24

func newPrefilter(re *syntax.Regexp) prefilter {
	return prefilter{minLen: minRunes(re), sets: requiredSets(re)}
}

// chars returns the characters of s. ok is false if s is not plain ASCII: then only the length
// can rule a match out, since other characters fold to ASCII letters.
func chars(s string) (c charSet, ok bool) {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return c, false
		}
		c.add(s[i])
	}
	return c, true
}

func (p *prefilter) mayMatch(length int, c charSet, ascii bool) bool {
	if length < p.minLen {
		return false
	}
	if ascii {
		for _, s := range p.sets {
			if !s.meets(c) {
				return false
			}
		}
	}
	return true
}

func requiredSets(re *syntax.Regexp) []charSet {
	switch re.Op {
	case syntax.OpLiteral:
		out := make([]charSet, 0, len(re.Rune))
		for _, r := range re.Rune {
			var c charSet
			if r < utf8.RuneSelf {
				c.add(byte(r))
			}
			if re.Flags&syntax.FoldCase != 0 {
				for o := unicode.SimpleFold(r); o != r; o = unicode.SimpleFold(o) {
					if o < utf8.RuneSelf {
						c.add(byte(o))
					}
				}
			}
			out = append(out, c)
		}
		return tidy(out)
	case syntax.OpCharClass:
		var c charSet
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1] && r < utf8.RuneSelf; r++ {
				c.add(byte(r))
			}
		}
		return []charSet{c}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredSets(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredSets(re.Sub[0])
		}
	case syntax.OpConcat:
		var out []charSet
		for _, s := range re.Sub {
			out = append(out, requiredSets(s)...)
		}
		return tidy(out)
	case syntax.OpAlternate:
		// (a and b) or (c and d) implies (a or c) and (a or d) and (b or c) and (b or d).
		out := requiredSets(re.Sub[0])
		for _, s := range re.Sub[1:] {
			var next []charSet
			for _, d := range requiredSets(s) {
				for _, c := range out {
					next = append(next, c.or(d))
				}
			}
			out = tidy(next)
		}
		return out
	}
	return nil
}

// tidy drops sets that another set implies, and keeps the smallest ones.
func tidy(sets []charSet) []charSet {
	slices.SortStableFunc(sets, func(a, b charSet) int { return a.size() - b.size() })
	var out []charSet
	for _, s := range sets {
		if len(out) < maxSets && !slices.ContainsFunc(out, s.contains) {
			out = append(out, s)
		}
	}
	return out
}

func minRunes(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return minRunes(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min * minRunes(re.Sub[0])
	case syntax.OpConcat:
		n := 0
		for _, s := range re.Sub {
			n += minRunes(s)
		}
		return n
	case syntax.OpAlternate:
		n := minRunes(re.Sub[0])
		for _, s := range re.Sub[1:] {
			n = min(n, minRunes(s))
		}
		return n
	}
	return 0
}
