// Package patternengine is the one-pass multi-pattern matcher behind the patternredact processor.
//
// Go's regexp package has no lazy DFA, so a single alternation of hundreds of rules runs on the
// slow NFA and is no faster than looping over the rules. The engine instead derives, from each
// rule's parsed regex, a cheap necessary condition (a set of literals, a byte class, a minimum
// length). One Aho-Corasick pass over the value evaluates the literal conditions of every rule at
// once; only rules whose condition holds run their regex. Most telemetry values contain no secret,
// so most values never reach a regex at all.
package patternengine

import (
	"math/bits"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxLiteralSet bounds the alternation fan-out we keep as literals.
	maxLiteralSet = 64
	// maxClassBits: a byte class wider than this filters almost nothing, so it is not used.
	maxClassBits = 24
	// maxRunBits: a run alphabet wider than this (e.g. [^"]) is not tracked. Wide alphabets
	// still pay off: the regex then runs on the qualifying runs instead of the whole value.
	maxRunBits = 96
)

type filterKind uint8

const (
	filterNone    filterKind = iota // rule always runs its regex
	filterLiteral                   // runs only if one of its literals occurs in the value
	filterClass                     // runs only if a byte of its class occurs in the value
)

// byteSet is a 256-bit set of byte values.
type byteSet [4]uint64

func (s *byteSet) add(b byte) { s[b>>6] |= 1 << (b & 63) }
func (s *byteSet) addRange(lo, hi int) {
	for b := lo; b <= hi; b++ {
		s.add(byte(b))
	}
}
func (s *byteSet) union(o *byteSet)           { s[0] |= o[0]; s[1] |= o[1]; s[2] |= o[2]; s[3] |= o[3] }
func (s *byteSet) intersects(o *byteSet) bool { return s[0]&o[0]|s[1]&o[1]|s[2]&o[2]|s[3]&o[3] != 0 }
func (s *byteSet) count() int {
	return bits.OnesCount64(s[0]) + bits.OnesCount64(s[1]) + bits.OnesCount64(s[2]) + bits.OnesCount64(s[3])
}

// prefilter is a necessary condition for a regex to match: if it does not hold for a value, the
// regex cannot match that value. It must never reject a value the regex would match.
type prefilter struct {
	kind     filterKind
	literals []string // ASCII-lowercased; the value is lowercased the same way while scanning
	// foldUnsafe is set when a case-insensitive literal contains k or s. Unicode folds K to
	// U+212A (Kelvin) and s to U+017F (long s), so a non-ASCII value can match without
	// containing the ASCII literal; such values bypass the literal filter for this rule.
	foldUnsafe bool
	class      byteSet
	minLen     int // minimum match length in bytes
	// When hasRun is set, every match is a contiguous run of at least minLen bytes drawn from
	// run, so a value without such a run cannot match. This is the filter for rules with no
	// useful literal, such as card numbers ([0-9 -]{13,}) or IBANs. It is ANDed with the others.
	hasRun bool
	run    byteSet
	// runWide: the alphabet took all bytes >= 0x80 for a large non-ASCII range, so a run can hold
	// arbitrary UTF-8 (including bytes that decode to U+FFFD on a substring); no windowing then.
	// Small non-ASCII rune sets (e.g. ſ and K added by (?i)) contribute their exact bytes instead.
	runWide bool
	// anchored: the regex uses ^ $ \A \z, whose meaning changes if the regex runs on a substring.
	anchored bool
}

// windowable reports whether the regex may run on each qualifying run (plus one byte of context
// on each side, so \b sees the same neighbours) instead of on the whole value. Every match lies
// inside one run, because every byte of a match is in the run alphabet.
func (pf *prefilter) windowable() bool { return pf.hasRun && !pf.runWide && !pf.anchored }

func buildPrefilter(re *syntax.Regexp) prefilter {
	pf := prefilter{minLen: minLen(re)}
	if run, wide, ok := runAlphabet(re); ok && run.count() <= maxRunBits {
		pf.hasRun, pf.run, pf.runWide = true, run, wide
	}
	pf.anchored = hasTextAnchor(re)
	if lits, unsafe, ok := requiredLiterals(re); ok {
		pf.kind, pf.literals, pf.foldUnsafe = filterLiteral, lits, unsafe
		return pf
	}
	if cls, ok := requiredClass(re); ok && cls.count() <= maxClassBits {
		pf.kind, pf.class = filterClass, cls
	}
	return pf
}

// requiredLiterals returns a set of strings such that every match of re contains at least one.
func requiredLiterals(re *syntax.Regexp) (lits []string, foldUnsafe, ok bool) {
	switch re.Op {
	case syntax.OpLiteral:
		s, unsafe, ok := literalString(re)
		if !ok {
			return nil, false, false
		}
		return []string{s}, unsafe, true
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return requiredLiterals(re.Sub[0])
		}
	case syntax.OpConcat:
		// Every child must match, so any child's literal set is sound; keep the most selective.
		for _, sub := range re.Sub {
			l, u, sok := requiredLiterals(sub)
			if sok && (!ok || moreSelective(l, lits)) {
				lits, foldUnsafe, ok = l, u, true
			}
		}
		// Adjacent children with small finite languages match one of their concatenations, so a
		// run of them gives longer, rarer literals: client[_-]?secret -> client_secret,
		// client-secret, clientsecret (instead of just "client").
		for _, run := range exactRuns(re.Sub) {
			if sok := len(run.set) > 0 && !slices.Contains(run.set, ""); sok && (!ok || moreSelective(run.set, lits)) {
				lits, foldUnsafe, ok = run.set, run.unsafe, true
			}
		}
		return lits, foldUnsafe, ok
	case syntax.OpAlternate:
		// A match comes from one branch, so every branch must contribute literals.
		for _, sub := range re.Sub {
			l, u, sok := requiredLiterals(sub)
			if !sok {
				return nil, false, false
			}
			lits = append(lits, l...)
			foldUnsafe = foldUnsafe || u
		}
		if len(lits) > maxLiteralSet {
			return nil, false, false
		}
		return dedupe(lits), foldUnsafe, true
	}
	return nil, false, false
}

// literalString renders a literal node in the scan alphabet (ASCII-lowercased bytes).
func literalString(re *syntax.Regexp) (s string, foldUnsafe, ok bool) {
	fold := re.Flags&syntax.FoldCase != 0
	var b strings.Builder
	for _, r := range re.Rune {
		if r >= utf8.RuneSelf {
			if fold && unicode.SimpleFold(r) != r {
				// Case-folded non-ASCII letters have equivalents with different encodings.
				return "", false, false
			}
			b.WriteRune(r)
			continue
		}
		lr := unicode.ToLower(r)
		if fold && (lr == 'k' || lr == 's') {
			foldUnsafe = true
		}
		b.WriteByte(byte(lr))
	}
	return b.String(), foldUnsafe, b.Len() > 0
}

func moreSelective(a, b []string) bool {
	ma, mb := shortest(a), shortest(b)
	if ma != mb {
		return ma > mb
	}
	return len(a) < len(b)
}

func shortest(lits []string) int {
	m := -1
	for _, l := range lits {
		if m < 0 || len(l) < m {
			m = len(l)
		}
	}
	return m
}

func dedupe(lits []string) []string {
	seen := make(map[string]struct{}, len(lits))
	out := lits[:0]
	for _, l := range lits {
		if _, dup := seen[l]; !dup {
			seen[l] = struct{}{}
			out = append(out, l)
		}
	}
	return out
}

// requiredClass returns a byte set such that every match of re contains at least one of its bytes.
// It is matched against the raw (not lowercased) value.
func requiredClass(re *syntax.Regexp) (cls byteSet, ok bool) {
	switch re.Op {
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if lo < utf8.RuneSelf {
				cls.addRange(int(lo), int(min(hi, utf8.RuneSelf-1)))
			}
			if hi >= utf8.RuneSelf {
				cls.addRange(0x80, 0xff) // any multi-byte encoding starts with a byte >= 0x80
			}
		}
		return cls, true
	case syntax.OpLiteral:
		r := re.Rune[0]
		if re.Flags&syntax.FoldCase != 0 {
			for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
				addRuneLead(&cls, f)
			}
		}
		addRuneLead(&cls, r)
		return cls, true
	case syntax.OpCapture, syntax.OpPlus:
		return requiredClass(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return requiredClass(re.Sub[0])
		}
	case syntax.OpConcat:
		best := -1
		for _, sub := range re.Sub {
			if c, sok := requiredClass(sub); sok && (best < 0 || c.count() < best) {
				cls, ok, best = c, true, c.count()
			}
		}
		return cls, ok
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			c, sok := requiredClass(sub)
			if !sok {
				return byteSet{}, false
			}
			cls.union(&c)
		}
		return cls, true
	}
	return byteSet{}, false
}

func addRuneLead(cls *byteSet, r rune) {
	if r < utf8.RuneSelf {
		cls.add(byte(r))
		return
	}
	var buf [utf8.UTFMax]byte
	utf8.EncodeRune(buf[:], r)
	cls.add(buf[0])
}

// minLen is a lower bound on the byte length of any match.
func minLen(re *syntax.Regexp) int {
	const ceiling = 1 << 20
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune) // each rune encodes to at least one byte
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return minLen(re.Sub[0])
	case syntax.OpRepeat:
		return min(re.Min*minLen(re.Sub[0]), ceiling)
	case syntax.OpConcat:
		n := 0
		for _, sub := range re.Sub {
			n = min(n+minLen(sub), ceiling)
		}
		return n
	case syntax.OpAlternate:
		n := ceiling
		for _, sub := range re.Sub {
			n = min(n, minLen(sub))
		}
		return n
	}
	return 0
}

// runAlphabet returns the set of every byte any match of re can contain. It fails for regexes that
// can match arbitrary bytes (., (?s).) or use constructs it does not model.
func runAlphabet(re *syntax.Regexp) (set byteSet, wide, ok bool) {
	const exactRunes = 16 // non-ASCII ranges up to this many runes add their exact bytes
	addExact := func(r rune) {
		if r == utf8.RuneError {
			wide = true // U+FFFD is also what a cut UTF-8 sequence decodes to
		}
		addRuneBytes(&set, r)
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			addExact(r)
			if re.Flags&syntax.FoldCase != 0 {
				for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
					addExact(f)
				}
			}
		}
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if lo < utf8.RuneSelf {
				set.addRange(int(lo), int(min(hi, utf8.RuneSelf-1)))
			}
			if hi < utf8.RuneSelf {
				continue
			}
			if lo = max(lo, utf8.RuneSelf); hi-lo < exactRunes {
				for r := lo; r <= hi; r++ {
					addExact(r)
				}
			} else {
				set.addRange(0x80, 0xff)
				wide = true
			}
		}
	case syntax.OpEmptyMatch, syntax.OpWordBoundary, syntax.OpNoWordBoundary,
		syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		// zero-width: contributes no bytes
	case syntax.OpCapture, syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat,
		syntax.OpConcat, syntax.OpAlternate:
		for _, sub := range re.Sub {
			c, w, sok := runAlphabet(sub)
			if !sok {
				return byteSet{}, false, false
			}
			set.union(&c)
			wide = wide || w
		}
	default:
		return byteSet{}, false, false
	}
	return set, wide, true
}

func addRuneBytes(set *byteSet, r rune) {
	var buf [utf8.UTFMax]byte
	n := utf8.EncodeRune(buf[:], r)
	for _, b := range buf[:n] {
		set.add(b)
	}
}

func hasTextAnchor(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		return true
	}
	for _, sub := range re.Sub {
		if hasTextAnchor(sub) {
			return true
		}
	}
	return false
}

type exactRun struct {
	set    []string
	unsafe bool
}

// exactRuns returns the cross products of maximal runs of adjacent children whose languages are
// small finite sets (see exactSet), in the scan alphabet.
func exactRuns(subs []*syntax.Regexp) []exactRun {
	var runs []exactRun
	cur := exactRun{set: []string{""}}
	n := 0
	flush := func() {
		if n > 1 {
			runs = append(runs, cur)
		}
		cur, n = exactRun{set: []string{""}}, 0
	}
	for _, sub := range subs {
		set, unsafe, ok := exactSet(sub)
		if ok {
			if prod := product(cur.set, set); len(prod) <= maxLiteralSet {
				cur.set, cur.unsafe = prod, cur.unsafe || unsafe
				n++
				continue
			}
		}
		flush()
		if ok {
			cur.set, cur.unsafe, n = set, unsafe, 1
		}
	}
	flush()
	return runs
}

func product(a, b []string) []string {
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return dedupe(out)
}

// exactSet returns every string re can match (ASCII-lowercased) when that set is small, treating
// zero-width assertions as matching "" (a superset, so still a sound necessary condition).
func exactSet(re *syntax.Regexp) (set []string, foldUnsafe, ok bool) {
	switch re.Op {
	case syntax.OpLiteral:
		s, u, ok := literalString(re)
		return []string{s}, u, ok
	case syntax.OpEmptyMatch, syntax.OpWordBoundary, syntax.OpNoWordBoundary,
		syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		return []string{""}, false, true
	case syntax.OpCharClass:
		const maxRunes = 8
		count := 0
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if re.Rune[i+1] >= utf8.RuneSelf {
				return nil, false, false
			}
			count += int(re.Rune[i+1]-re.Rune[i]) + 1
		}
		if count > maxRunes {
			return nil, false, false
		}
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				set = append(set, string(rune(lowerASCII(byte(r)))))
			}
		}
		return dedupe(set), false, true
	case syntax.OpCapture:
		return exactSet(re.Sub[0])
	case syntax.OpQuest:
		s, u, ok := exactSet(re.Sub[0])
		if !ok {
			return nil, false, false
		}
		return dedupe(append([]string{""}, s...)), u, true
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			s, u, ok := exactSet(sub)
			if !ok {
				return nil, false, false
			}
			set, foldUnsafe = append(set, s...), foldUnsafe || u
		}
		if set = dedupe(set); len(set) > maxLiteralSet {
			return nil, false, false
		}
		return set, foldUnsafe, true
	case syntax.OpConcat:
		set = []string{""}
		for _, sub := range re.Sub {
			s, u, ok := exactSet(sub)
			if !ok {
				return nil, false, false
			}
			if set = product(set, s); len(set) > maxLiteralSet {
				return nil, false, false
			}
			foldUnsafe = foldUnsafe || u
		}
		return set, foldUnsafe, true
	}
	return nil, false, false
}
