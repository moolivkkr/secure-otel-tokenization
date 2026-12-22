package pdatawalk

import "regexp/syntax"

const never = 1 << 20 // longer than any number

// MinNumberLen returns the length of the shortest decimal integer (digits and "-") any of the
// patterns could match, for Walker.MinNumberLen; 0 if none can match a number at all. It is a
// lower bound: it ignores word boundaries and the like, so no matching number is ever skipped.
func MinNumberLen(patterns ...string) int {
	n := never
	for _, p := range patterns {
		re, err := syntax.Parse(p, syntax.Perl)
		if err != nil {
			return 1 // unknown: skip nothing
		}
		n = min(n, max(1, minNumeric(re)))
	}
	if n >= never {
		return 0
	}
	return n
}

func isNumeric(r rune) bool { return r == '-' || r >= '0' && r <= '9' }

func minNumeric(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpNoMatch:
		return never
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if !isNumeric(r) {
				return never
			}
		}
		return len(re.Rune)
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if lo <= '-' && '-' <= hi || lo <= '9' && '0' <= hi {
				return 1
			}
		}
		return never
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return minNumeric(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min == 0 {
			return 0
		}
		return min(never, re.Min*minNumeric(re.Sub[0]))
	case syntax.OpConcat:
		n := 0
		for _, s := range re.Sub {
			n = min(never, n+minNumeric(s))
		}
		return n
	case syntax.OpAlternate:
		n := never
		for _, s := range re.Sub {
			n = min(n, minNumeric(s))
		}
		return n
	}
	return 0 // star, quest, empty-width
}

// IsNumber reports whether s consists of digits and "-" only, as a visited number does.
func IsNumber(s string) bool {
	for _, r := range s {
		if !isNumeric(r) {
			return false
		}
	}
	return s != ""
}
