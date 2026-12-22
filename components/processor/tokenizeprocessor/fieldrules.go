package tokenizeprocessor // import "github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
	"github.com/moolivkkr/opentelemetry-custom/internal/pdatawalk"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// Defaults for max_rules and max_pattern_length, the same as the pattern engine's.
const (
	defaultMaxRules         = 1000
	defaultMaxPatternLength = 4096
)

var classRegexp = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// fieldRules is the compiled field_rules. It is immutable after link and safe for concurrent use;
// all per-batch state is in fieldRun.
type fieldRules struct {
	rules []fieldRule
	// keys finds candidate rules by the last segment of a (folded) key, in rule order.
	keys      map[string][]fieldKey
	patterns  []int // rules with a pattern
	elsewhere bool  // some rule has replace_elsewhere
	minNumber int   // shortest number a pattern rule could match; 0 = none

	tokenizer engine.Tokenizer
	ruleIDs   map[string]bool // rule IDs whose [REDACTED:<id>] placeholders are left alone
}

type fieldRule struct {
	id, class   string
	mask        bool
	elsewhere   bool
	pattern     *regexp.Regexp
	filter      prefilter
	literals    []string // folded; a match contains one of them. nil = unknown
	only        *regexp.Regexp
	except      map[string]bool // folded
	exceptMatch *regexp.Regexp
}

type fieldKey struct {
	rule int
	path string // folded
}

// compileFieldRules returns nil if there are no field rules.
func compileFieldRules(c *Config) (*fieldRules, error) {
	if len(c.FieldRules) == 0 {
		return nil, nil
	}
	maxRules, maxLen := c.MaxRules, c.MaxPatternLength
	if maxRules <= 0 {
		maxRules = defaultMaxRules
	}
	if maxLen <= 0 {
		maxLen = defaultMaxPatternLength
	}
	if len(c.FieldRules) > maxRules {
		return nil, fmt.Errorf("field_rules: %d rules exceeds the limit of %d", len(c.FieldRules), maxRules)
	}
	f := &fieldRules{keys: map[string][]fieldKey{}}
	seen := map[string]bool{}
	var errs []error
	var patterns []string
	for i, spec := range c.FieldRules {
		r, err := compileFieldRule(spec, maxLen)
		if err == nil && seen[spec.ID] {
			err = errors.New("duplicate id")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("field_rules[%d] %q: %w", i, spec.ID, err))
			continue
		}
		seen[spec.ID] = true
		f.rules = append(f.rules, r)
		f.elsewhere = f.elsewhere || r.elsewhere
		if r.pattern != nil {
			f.patterns = append(f.patterns, i)
			patterns = append(patterns, spec.Pattern)
		}
		for _, k := range spec.Keys {
			k = fold(k)
			last := k[strings.LastIndexByte(k, '.')+1:]
			f.keys[last] = append(f.keys[last], fieldKey{i, k})
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	f.minNumber = pdatawalk.MinNumberLen(patterns...)
	return f, nil
}

func compileFieldRule(s FieldRule, maxLen int) (fieldRule, error) {
	r := fieldRule{id: s.ID, class: s.Class, elsewhere: s.ReplaceElsewhere}
	if s.ID == "" {
		return r, errors.New("missing id")
	}
	switch s.Action {
	case "", "tokenize":
	case "mask":
		r.mask = true
	default:
		return r, fmt.Errorf("action %q not supported (use tokenize or mask)", s.Action)
	}
	if r.class == "" {
		r.class = s.ID
	}
	if !classRegexp.MatchString(r.class) && (!r.mask || s.Class != "") {
		return r, fmt.Errorf("class %q: use 1-32 of [a-z0-9_-]", r.class)
	}
	if (len(s.Keys) == 0) == (s.Pattern == "") {
		return r, errors.New("set exactly one of keys and pattern")
	}
	for _, k := range s.Keys {
		if k == "" || strings.HasPrefix(k, ".") || strings.HasSuffix(k, ".") {
			return r, fmt.Errorf("invalid key %q", k)
		}
	}
	for _, p := range []struct {
		name, expr string
		re         **regexp.Regexp
	}{{"pattern", s.Pattern, &r.pattern}, {"only", s.Only, &r.only}, {"except_pattern", s.ExceptPattern, &r.exceptMatch}} {
		if p.expr == "" {
			continue
		}
		if len(p.expr) > maxLen {
			return r, fmt.Errorf("%s is %d bytes, limit %d", p.name, len(p.expr), maxLen)
		}
		re, err := regexp.Compile(p.expr)
		if err != nil {
			return r, fmt.Errorf("%s: %w", p.name, err)
		}
		*p.re = re
	}
	if r.pattern != nil {
		if n := r.pattern.NumSubexp(); n != 1 {
			return r, fmt.Errorf("pattern has %d capture groups, need exactly 1 (use (?:...) for the others)", n)
		}
		if ast, err := syntax.Parse(s.Pattern, syntax.Perl); err == nil {
			r.filter, r.literals = newPrefilter(ast), necessaryLiterals(ast)
		}
	}
	if len(s.Except) > 0 {
		r.except = make(map[string]bool, len(s.Except))
		for _, e := range s.Except {
			r.except[fold(e)] = true
		}
	}
	return r, nil
}

// link sets what is only known at start.
func (f *fieldRules) link(tok engine.Tokenizer, packRuleIDs []string) {
	f.tokenizer = tok
	f.ruleIDs = map[string]bool{}
	for _, id := range packRuleIDs {
		f.ruleIDs[id] = true
	}
	for i := range f.rules {
		f.ruleIDs[f.rules[i].id] = true
	}
}

// applies reports whether the rule covers value v.
func (r *fieldRule) applies(v string) bool {
	return v != "" && v != "-" &&
		(r.only == nil || r.only.MatchString(v)) &&
		(r.except == nil || !r.except[fold(v)]) &&
		(r.exceptMatch == nil || !r.exceptMatch.MatchString(v))
}

// fieldStats counts by field rule index. It never holds values.
type fieldStats struct {
	tokens, masked []int64
	failures       int64 // masked because tokenization failed
}

// fieldRun is the state of one batch.
type fieldRun struct {
	*fieldRules
	st     fieldStats
	path   []byte
	found  []foundValue // replace_elsewhere values of the current record
	shared []foundValue // those of the current resource's attributes
	all    []foundValue // those of every record under the current resource
	seen   map[foundValue]bool
	m      matcher
}

// foundValue is a value to replace elsewhere, folded.
type foundValue struct {
	text string
	rule int
}

// logs applies, per record: key rules, rule packs, pattern rules, replace_elsewhere. Resource and
// scope attributes belong to every record below them: their values are replaced in each of those
// records, and any record's values are replaced in them.
func (f *fieldRules) logs(ld plog.Logs, packs pdatawalk.Walker) fieldStats {
	r := &fieldRun{fieldRules: f, st: fieldStats{tokens: make([]int64, len(f.rules)), masked: make([]int64, len(f.rules))}}
	r.m.run = r
	patterns := pdatawalk.Walker{Fn: r.replacePatterns, MinNumberLen: f.minNumber}
	for _, rl := range ld.ResourceLogs().All() {
		res := rl.Resource().Attributes()
		r.found, r.all = r.found[:0], r.all[:0]
		clear(r.seen)
		if packs.ResourceAttributes {
			r.keyRules("resource", res)
			packs.Attributes(res)
			if len(f.patterns) > 0 {
				patterns.Attributes(res)
			}
		}
		for _, sl := range rl.ScopeLogs().All() {
			packs.Attributes(sl.Scope().Attributes())
			if len(f.patterns) > 0 {
				patterns.Attributes(sl.Scope().Attributes())
			}
		}
		r.shared = append(r.shared[:0], r.found...)
		sharedAttrs := packs.ResourceAttributes && res.Len() > 0
		for _, sl := range rl.ScopeLogs().All() {
			sharedAttrs = sharedAttrs || sl.Scope().Attributes().Len() > 0
			for _, lr := range sl.LogRecords().All() {
				r.found = append(r.found[:0], r.shared...)
				r.keyRules("attributes", lr.Attributes())
				r.path = append(r.path[:0], "body"...)
				r.keyValue(lr.Body())
				packs.LogRecord(lr)
				if len(f.patterns) > 0 {
					patterns.LogRecord(lr)
				}
				if len(r.found) > 0 {
					r.m.build(r.found).LogRecord(lr)
				}
				if f.elsewhere {
					r.remember(r.found[len(r.shared):])
				}
			}
		}
		r.all = append(r.all, r.shared...)
		if !sharedAttrs || len(r.all) == 0 {
			continue
		}
		w := r.m.build(r.all)
		if packs.ResourceAttributes {
			w.Attributes(res)
		}
		for _, sl := range rl.ScopeLogs().All() {
			w.Attributes(sl.Scope().Attributes())
		}
	}
	return r.st
}

func (r *fieldRun) remember(vs []foundValue) {
	for _, v := range vs {
		if !r.seen[v] {
			if r.seen == nil {
				r.seen = map[foundValue]bool{}
			}
			r.seen[v] = true
			r.all = append(r.all, v)
		}
	}
}

// keyRules applies the key rules to every leaf of m, whose path is root.
func (r *fieldRun) keyRules(root string, m pcommon.Map) {
	if len(r.keys) == 0 {
		return
	}
	r.path = append(r.path[:0], root...)
	r.keyMap(m)
}

func (r *fieldRun) keyMap(m pcommon.Map) {
	n := len(r.path)
	for k, v := range m.All() {
		r.path = appendFold(append(r.path[:n], '.'), k)
		r.keyValue(v)
	}
	r.path = r.path[:n]
}

// keyValue applies the key rules to the value at r.path. Slice elements have the slice's path.
func (r *fieldRun) keyValue(v pcommon.Value) {
	var s string
	switch v.Type() {
	case pcommon.ValueTypeMap:
		r.keyMap(v.Map())
		return
	case pcommon.ValueTypeSlice:
		for _, e := range v.Slice().All() {
			r.keyValue(e)
		}
		return
	case pcommon.ValueTypeStr, pcommon.ValueTypeInt, pcommon.ValueTypeDouble:
	default:
		return
	}
	last := 0
	for i := len(r.path) - 1; i >= 0; i-- {
		if r.path[i] == '.' {
			last = i + 1
			break
		}
	}
	for _, k := range r.keys[string(r.path[last:])] {
		if at := len(r.path) - len(k.path); at < 0 || string(r.path[at:]) != k.path || at > 0 && r.path[at-1] != '.' {
			continue
		}
		if s == "" {
			switch v.Type() {
			case pcommon.ValueTypeInt:
				s = strconv.FormatInt(v.Int(), 10)
			case pcommon.ValueTypeDouble:
				s = strconv.FormatFloat(v.Double(), 'f', -1, 64)
			default:
				s = v.Str()
			}
			if s == "" || r.alreadyReplaced(s) {
				return
			}
		}
		if rule := &r.rules[k.rule]; rule.applies(s) {
			v.SetStr(r.replace(k.rule, s))
			r.collect(k.rule, s)
			return
		}
	}
}

// alreadyReplaced reports whether s holds a token, or is a placeholder of one of our rules.
func (f *fieldRules) alreadyReplaced(s string) bool {
	if strings.Contains(s, tokencrypto.Prefix) && tokencrypto.TokenRegexp.MatchString(s) {
		return true
	}
	return strings.HasPrefix(s, redactedPrefix) && strings.HasSuffix(s, "]") && f.ruleIDs[s[len(redactedPrefix):len(s)-1]]
}

const redactedPrefix = "[REDACTED:"

// isToken reports whether s is exactly one token.
func isToken(s string) bool {
	if !strings.HasPrefix(s, tokencrypto.Prefix) {
		return false
	}
	l := tokencrypto.TokenRegexp.FindStringIndex(s)
	return l != nil && l[0] == 0 && l[1] == len(s)
}

// replace returns the token or placeholder for s. It never returns s: a failure masks.
func (r *fieldRun) replace(rule int, s string) string {
	fr := &r.rules[rule]
	if fr.mask {
		return r.redact(rule)
	}
	tok, err := r.tokenizer.Tokenize(fr.id, fr.class, s)
	if err != nil {
		r.st.failures++
		return redactedPrefix + fr.id + "]"
	}
	r.st.tokens[rule]++
	return tok
}

func (r *fieldRun) redact(rule int) string {
	r.st.masked[rule]++
	return redactedPrefix + r.rules[rule].id + "]"
}

// replacePatterns runs the pattern rules over one string.
func (r *fieldRun) replacePatterns(s string, _ engine.Scope) (string, bool) {
	if isToken(s) {
		return s, false // protected as a whole
	}
	changed := false
	set, ascii := chars(s)
	for _, i := range r.patterns {
		fr := &r.rules[i]
		if !fr.filter.mayMatch(len(s), set, ascii) {
			continue
		}
		if fr.literals != nil && !mayContain(s, fr.literals) {
			continue
		}
		locs := fr.pattern.FindAllStringSubmatchIndex(s, -1)
		if len(locs) == 0 {
			continue
		}
		prot := r.protected(s)
		var out strings.Builder
		prev := 0
		for _, l := range locs {
			a, b := l[2], l[3]
			if a < 0 || overlapsAny(prot, a, b) || !fr.applies(s[a:b]) {
				continue
			}
			out.WriteString(s[prev:a])
			out.WriteString(r.replace(i, s[a:b]))
			r.collect(i, s[a:b])
			prev = b
		}
		if prev > 0 {
			out.WriteString(s[prev:])
			s, changed = out.String(), true
			set, ascii = chars(s)
		}
	}
	return s, changed
}

// protected returns the spans no rule may touch: existing tokens and our own placeholders.
func (f *fieldRules) protected(s string) [][]int {
	var out [][]int
	if strings.Contains(s, tokencrypto.Prefix) {
		out = tokencrypto.TokenRegexp.FindAllStringIndex(s, -1)
	}
	for i := 0; ; {
		k := strings.Index(s[i:], redactedPrefix)
		if k < 0 {
			return out
		}
		start := i + k
		i = start + len(redactedPrefix)
		if end := strings.IndexByte(s[i:], ']'); end >= 0 && f.ruleIDs[s[i:i+end]] {
			out = append(out, []int{start, i + end + 1})
		}
	}
}

func overlapsAny(spans [][]int, a, b int) bool {
	for _, p := range spans {
		if a < p[1] && p[0] < b {
			return true
		}
	}
	return false
}

// minElsewhere is the shortest value, in characters, that is replaced elsewhere.
const minElsewhere = 3

// collect remembers a replaced value for replace_elsewhere, and its bare user name if it has a
// domain part (CORP\alice; for class username also alice@corp.example.com).
func (r *fieldRun) collect(rule int, v string) {
	fr := &r.rules[rule]
	if !fr.elsewhere {
		return
	}
	r.addFound(rule, v)
	bare := v
	if fr.class == "username" {
		bare = tokencrypto.Normalize(fr.class, v)
	} else if domain, user, ok := strings.Cut(v, `\`); ok && domain != "" && !strings.ContainsAny(domain, "/:") && !strings.Contains(user, `\`) {
		bare = user
	}
	if len(bare) != len(v) && r.bareApplies(fr, bare) {
		r.addFound(rule, bare)
	}
}

// bareApplies is applies without only, which describes the full value.
func (r *fieldRun) bareApplies(fr *fieldRule, v string) bool {
	return !fr.except[fold(v)] && (fr.exceptMatch == nil || !fr.exceptMatch.MatchString(v))
}

func (r *fieldRun) addFound(rule int, v string) {
	v = strings.TrimSpace(v)
	if utf8.RuneCountInString(v) < minElsewhere {
		return
	}
	fv := foundValue{fold(v), rule}
	if !slices.Contains(r.found, fv) {
		r.found = append(r.found, fv)
	}
}

// matcher finds whole-word, case-insensitive occurrences of a set of values in one pass. Values
// are compared as text, never compiled, so their characters have no special meaning.
type matcher struct {
	run    *fieldRun
	needle []needle
	words  map[string][]int // folded first word of a needle -> needles
	first  [utf8.RuneSelf]bool
	buf    []byte
	spans  []matchSpan
}

type needle struct {
	lead string // what precedes the first word; compared exactly
	text string // from the first word on, folded
	rule int
	word bool // ends in a word character: a match must end at a word boundary
}

type matchSpan struct{ start, end, rule int }

// build loads the values and returns a walker that replaces them. Valid until the next build.
func (m *matcher) build(vs []foundValue) pdatawalk.Walker {
	if m.words == nil {
		m.words = map[string][]int{}
	}
	clear(m.words)
	m.needle, m.first = m.needle[:0], [utf8.RuneSelf]bool{}
	w := pdatawalk.Walker{Fn: m.replace}
	for _, v := range vs {
		start, end := 0, 0
		for start < len(v.text) {
			if end = wordEnd(v.text, start); end > start {
				break
			}
			_, n := utf8.DecodeRuneInString(v.text[start:])
			start += n
		}
		if start == len(v.text) {
			continue // punctuation only: no word to find it by
		}
		last, _ := utf8.DecodeLastRuneInString(v.text)
		word := v.text[start:end]
		m.words[word] = append(m.words[word], len(m.needle))
		m.needle = append(m.needle, needle{v.text[:start], v.text[start:], v.rule, runeKind(last) == kindWord})
		if word[0] < utf8.RuneSelf {
			m.first[word[0]] = true
		}
		if pdatawalk.IsNumber(v.text) {
			w.MinNumberLen = minElsewhere
		}
	}
	return w
}

func (m *matcher) replace(s string, _ engine.Scope) (string, bool) {
	if isToken(s) {
		return s, false
	}
	m.spans = m.spans[:0]
	for i := 0; i < len(s); {
		end := wordEnd(s, i)
		if end == i {
			_, n := utf8.DecodeRuneInString(s[i:])
			i += n
			continue
		}
		n := len(m.spans)
		m.matchAt(s, i, end)
		// Text that holds escaped text (JSON in a string): in `Name:\talice` the t is not part of
		// the word.
		if len(m.spans) == n && i > 0 && s[i-1] == '\\' && end-i > 1 && strings.IndexByte("tnrfv", s[i]) >= 0 {
			m.matchAt(s, i+1, end)
		}
		i = end
	}
	if len(m.spans) == 0 {
		return s, false
	}
	if prot := m.run.protected(s); len(prot) > 0 {
		m.spans = slices.DeleteFunc(m.spans, func(sp matchSpan) bool { return overlapsAny(prot, sp.start, sp.end) })
	}
	return m.rewrite(s)
}

// matchAt adds a span for every needle that matches at the word s[start:end].
func (m *matcher) matchAt(s string, start, end int) {
	if b := s[start]; b < utf8.RuneSelf && !m.first[lowerASCII(b)] {
		return
	}
	m.buf = appendFold(m.buf[:0], s[start:end])
	for _, i := range m.words[string(m.buf)] {
		n := &m.needle[i]
		if !strings.HasSuffix(s[:start], n.lead) {
			continue
		}
		size, ok := foldPrefix(s[start:], n.text)
		if !ok {
			continue
		}
		stop := start + size
		if n.word && stop < len(s) {
			if next, _ := utf8.DecodeRuneInString(s[stop:]); runeKind(next) == kindWord {
				continue
			}
		}
		m.spans = append(m.spans, matchSpan{start - len(n.lead), stop, n.rule})
	}
}

// rewrite replaces the spans. Among overlapping spans the longest wins. As in the pattern engine,
// an overlap is masked as a whole if a mask rule takes part, or if the longest span does not
// cover it: nothing is left in clear and nothing masked ends up inside a revealable token.
func (m *matcher) rewrite(s string) (string, bool) {
	spans := m.spans
	if len(spans) == 0 {
		return s, false
	}
	slices.SortFunc(spans, func(a, b matchSpan) int { return a.start - b.start })
	var out strings.Builder
	prev := 0
	for i := 0; i < len(spans); {
		start, end, best, masker := spans[i].start, spans[i].end, spans[i], -1
		for ; i < len(spans) && spans[i].start < end; i++ {
			sp := spans[i]
			end = max(end, sp.end)
			if d := (sp.end - sp.start) - (best.end - best.start); d > 0 || d == 0 && sp.rule < best.rule {
				best = sp
			}
			if m.run.rules[sp.rule].mask && masker < 0 {
				masker = sp.rule
			}
		}
		out.WriteString(s[prev:start])
		switch {
		case masker >= 0:
			out.WriteString(m.run.redact(masker))
		case best.start == start && best.end == end:
			out.WriteString(m.run.replace(best.rule, s[start:end]))
		default:
			out.WriteString(m.run.redact(best.rule))
		}
		prev = end
	}
	out.WriteString(s[prev:])
	return out.String(), true
}

type kind uint8

const (
	kindOther  kind = iota
	kindWord        // letters, digits, marks, underscore
	kindSingle      // scripts written without spaces: every character is a word of its own
)

var unspaced = []*unicode.RangeTable{unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul,
	unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar}

func runeKind(r rune) kind {
	switch {
	case r < utf8.RuneSelf:
		if r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return kindWord
		}
		return kindOther
	case unicode.In(r, unspaced...):
		return kindSingle
	case unicode.IsLetter(r), unicode.IsNumber(r), unicode.IsMark(r):
		return kindWord
	}
	return kindOther
}

// wordEnd returns the end of the word starting at s[i], or i if there is none.
func wordEnd(s string, i int) int {
	for j := i; ; {
		if j == len(s) {
			return j
		}
		r, n := rune(s[j]), 1
		if r >= utf8.RuneSelf {
			r, n = utf8.DecodeRuneInString(s[j:])
		}
		switch runeKind(r) {
		case kindWord:
			j += n
		case kindSingle:
			if j == i {
				j += n
			}
			return j
		default:
			return j
		}
	}
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		b += 'a' - 'A'
	}
	return b
}

// foldRune maps all runes that are equal under simple case folding to one of them.
func foldRune(r rune) rune {
	if r < utf8.RuneSelf {
		return rune(lowerASCII(byte(r)))
	}
	least := r
	for o := unicode.SimpleFold(r); o != r; o = unicode.SimpleFold(o) {
		least = min(least, o)
	}
	if least < utf8.RuneSelf {
		return rune(lowerASCII(byte(least)))
	}
	return least
}

func appendFold(dst []byte, s string) []byte {
	for i := 0; i < len(s); {
		if b := s[i]; b < utf8.RuneSelf {
			dst = append(dst, lowerASCII(b))
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		dst = utf8.AppendRune(dst, foldRune(r))
		i += n
	}
	return dst
}

func fold(s string) string { return string(appendFold(make([]byte, 0, len(s)), s)) }

// foldPrefix reports whether s starts with folded (ignoring case) and how many bytes of s that is.
// The two can differ in length: folding may change a character's size.
func foldPrefix(s, folded string) (int, bool) {
	i := 0
	for _, want := range folded {
		if i == len(s) {
			return 0, false
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if foldRune(r) != want {
			return 0, false
		}
		i += n
	}
	return i, true
}

// necessaryLiterals returns folded ASCII strings one of which is in every match of re, or nil if
// it finds none. It only saves regex runs.
func necessaryLiterals(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf {
				return nil
			}
		}
		if len(re.Rune) < 2 {
			return nil // too common to be worth a scan
		}
		return []string{fold(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return necessaryLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return necessaryLiterals(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		for _, s := range re.Sub {
			if l := necessaryLiterals(s); l != nil && (best == nil || shortest(l) > shortest(best)) {
				best = l
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, s := range re.Sub {
			l := necessaryLiterals(s)
			if l == nil {
				return nil
			}
			all = append(all, l...)
		}
		return all
	}
	return nil
}

func shortest(l []string) int {
	n := len(l[0])
	for _, s := range l {
		n = min(n, len(s))
	}
	return n
}

// mayContain reports whether s contains one of the folded ASCII literals, ignoring case. It says
// yes for any non-ASCII s, where characters such as U+017F also fold to ASCII letters.
func mayContain(s string, lits []string) bool {
	var first [utf8.RuneSelf]bool
	for _, l := range lits {
		first[l[0]] = true
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= utf8.RuneSelf {
			return true
		}
		if !first[lowerASCII(b)] {
			continue
		}
		for _, l := range lits {
			if len(s)-i >= len(l) && strings.EqualFold(s[i:i+len(l)], l) {
				return true
			}
		}
	}
	return false
}
