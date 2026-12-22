package patternengine

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// The false-positive stage runs on each candidate match after its regex and validator, so its
// cost is paid per match, not per value: most values never reach it. It follows the Vertix DLP
// composer schema (see RulePack), in composer's per-match order: ignore expressions, text
// filters, whole word, suppression rules, proximity. Any check that fails drops the match.

const (
	defaultProximityDistance = 300
	defaultNegativeDistance  = 100
	defaultPrefixDistance    = 30
	defaultSuffixDistance    = 20
	defaultKeywordDistance   = 60
	// maxContextDistance bounds the bytes a context check may read on each side of a match.
	maxContextDistance = 4096
)

// fpChecks are one rule's compiled false-positive checks; nil when the rule has none.
type fpChecks struct {
	ignore                                      []*regexp.Regexp
	startsWith, endsWith, contains, notContains []string
	wholeWord                                   bool
	prox                                        *proximity
	supps                                       []int // indices into Engine.supps
}

type proximity struct {
	keywords      []string // ASCII-lowercased
	dist          int
	before, after bool
	required      bool
	wholeWord     bool
	negative      []string
	negDist       int
	negWholeWord  bool
}

type suppression struct {
	id                     string
	appliesTo              map[string]bool
	prefix, suffix         []*regexp.Regexp
	prefixDist, suffixDist int
	keywords               []string // ASCII-lowercased
	kwDist                 int
	kwWholeWord            bool
	known                  map[string]struct{}
	inURL, inPath          bool
	inside                 []*regexp.Regexp
	insideZone             []int // per inside regex: index of group "zone", 0 = whole match
	// insideLits: per inside regex, literals one of which every match contains; nil = none known.
	// A value without any skips that regex, so values without an ARN never pay for the ARN scan.
	insideLits [][]string
}

func compileFP(s RuleSpec, maxPattern int) (*fpChecks, error) {
	f := &fpChecks{
		startsWith: s.MatchStartsWith, endsWith: s.MatchEndsWith,
		contains: s.MatchContains, notContains: s.MatchNotContains,
		wholeWord: s.WholeWordOnly,
	}
	for _, x := range append(append([]string(nil), s.IgnoreExpressions...), s.ExcludeExpressions...) {
		re, err := compileBounded(x, maxPattern)
		if err != nil {
			return nil, fmt.Errorf("ignore/exclude expression %q: %w", x, err)
		}
		f.ignore = append(f.ignore, re)
	}
	if p := s.Proximity; p != nil {
		var err error
		if f.prox, err = compileProximity(p); err != nil {
			return nil, fmt.Errorf("proximity: %w", err)
		}
	}
	if len(f.ignore) == 0 && len(f.startsWith)+len(f.endsWith)+len(f.contains)+len(f.notContains) == 0 &&
		!f.wholeWord && f.prox == nil && len(s.SuppressionRefs) == 0 {
		return nil, nil
	}
	return f, nil
}

func compileProximity(p *ProximitySpec) (*proximity, error) {
	x := &proximity{required: p.ContextRequired, keywords: lowerAll(p.ContextKeywords), negative: lowerAll(p.NegativeKeywords)}
	if slices.Contains(x.keywords, "") || slices.Contains(x.negative, "") {
		return nil, errors.New("empty keyword")
	}
	if len(x.keywords) > 0 && !x.required {
		return nil, errors.New("context_keywords without context_required: a score boost has no effect on redaction")
	}
	if x.required && len(x.keywords) == 0 {
		return nil, errors.New("context_required needs context_keywords")
	}
	if len(x.keywords) == 0 && len(x.negative) == 0 {
		return nil, errors.New("needs context_keywords or negative_keywords")
	}
	var err error
	if x.dist, err = distance(p.DistanceChars, defaultProximityDistance, "distance_chars"); err != nil {
		return nil, err
	}
	if x.negDist, err = distance(p.NegativeDistance, defaultNegativeDistance, "negative_distance"); err != nil {
		return nil, err
	}
	switch p.SearchDirection {
	case "", "both":
		x.before, x.after = true, true
	case "before":
		x.before = true
	case "after":
		x.after = true
	default:
		return nil, fmt.Errorf("search_direction %q: use both, before or after", p.SearchDirection)
	}
	if x.wholeWord, err = wholeWordMode(p.ContextMatch, "context_match"); err != nil {
		return nil, err
	}
	if x.negWholeWord, err = wholeWordMode(p.NegativeMatch, "negative_match"); err != nil {
		return nil, err
	}
	return x, nil
}

func compileSuppression(s SuppressionSpec, maxPattern int) (suppression, error) {
	p := suppression{id: s.ID, appliesTo: map[string]bool{}, keywords: lowerAll(s.SuppressKeywords),
		known: map[string]struct{}{}, inURL: s.SuppressInURL, inPath: s.SuppressInFilePath}
	if s.ID == "" {
		return p, errors.New("missing id")
	}
	switch {
	case s.SuppressionAction != "" && s.SuppressionAction != "disqualify":
		return p, fmt.Errorf("suppression_action %q: only disqualify applies to redaction", s.SuppressionAction)
	case s.ScorePenalty != 0 || s.ConfidenceDelta != 0:
		return p, errors.New("score_penalty and confidence_delta need scoring; redaction disqualifies")
	case s.SuppressInCodeBlock || s.SuppressInEmailHeader || s.SuppressInHTMLTag:
		return p, errors.New("suppress_in_code_block, _email_header and _html_tag do not apply to telemetry")
	}
	if slices.Contains(p.keywords, "") {
		return p, errors.New("empty suppress keyword")
	}
	for _, id := range s.AppliesToEntityTypes {
		p.appliesTo[id] = true
	}
	for _, v := range s.KnownFPValues {
		p.known[v] = struct{}{}
	}
	var err error
	compileAll := func(exprs []string, what string) ([]*regexp.Regexp, error) {
		var out []*regexp.Regexp
		for _, x := range exprs {
			re, err := compileBounded(x, maxPattern)
			if err != nil {
				return nil, fmt.Errorf("%s %q: %w", what, x, err)
			}
			out = append(out, re)
		}
		return out, nil
	}
	if p.prefix, err = compileAll(s.PrefixPatterns, "prefix pattern"); err != nil {
		return p, err
	}
	if p.suffix, err = compileAll(s.SuffixPatterns, "suffix pattern"); err != nil {
		return p, err
	}
	if p.inside, err = compileAll(s.SuppressInsidePatterns, "inside pattern"); err != nil {
		return p, err
	}
	for _, re := range p.inside {
		p.insideZone = append(p.insideZone, max(re.SubexpIndex("zone"), 0))
		var lits []string
		if ast, err := syntax.Parse(re.String(), syntax.Perl); err == nil {
			if l, unsafe, ok := requiredLiterals(ast); ok && !unsafe {
				lits = l
			}
		}
		p.insideLits = append(p.insideLits, lits)
	}
	if p.prefixDist, err = distance(s.PrefixDistance, defaultPrefixDistance, "prefix_distance"); err != nil {
		return p, err
	}
	if p.suffixDist, err = distance(s.SuffixDistance, defaultSuffixDistance, "suffix_distance"); err != nil {
		return p, err
	}
	if p.kwDist, err = distance(s.KeywordDistance, defaultKeywordDistance, "keyword_distance"); err != nil {
		return p, err
	}
	if p.kwWholeWord, err = wholeWordMode(s.KeywordMatch, "keyword_match"); err != nil {
		return p, err
	}
	if len(p.prefix)+len(p.suffix)+len(p.keywords)+len(p.known)+len(p.inside) == 0 && !p.inURL && !p.inPath {
		return p, errors.New("has no condition")
	}
	return p, nil
}

// linkSuppressions attaches suppressions to rules: by suppression_refs, and by
// applies_to_entity_types (rule id or class; empty = every tokenize/hash rule, never a mask rule,
// because suppressing a secret pattern by context would let a credential through).
func (e *Engine) linkSuppressions(specs []RuleSpec) error {
	byID := map[string]int{}
	for i := range e.supps {
		byID[e.supps[i].id] = i
	}
	var errs []error
	for i := range e.rules {
		r := &e.rules[i]
		var idx []int
		for _, ref := range specs[i].SuppressionRefs {
			si, ok := byID[ref]
			if !ok {
				errs = append(errs, fmt.Errorf("rule %q: unknown suppression %q", r.id, ref))
				continue
			}
			idx = append(idx, si)
		}
		for si := range e.supps {
			p := &e.supps[si]
			if p.appliesTo[r.id] || p.appliesTo[r.class] || (len(p.appliesTo) == 0 && r.action != ActionMask) {
				if !slices.Contains(idx, si) {
					idx = append(idx, si)
				}
			}
		}
		if len(idx) == 0 {
			continue
		}
		if r.fp == nil {
			r.fp = &fpChecks{}
			if r.anchored == nil {
				r.anchored = regexp.MustCompile(`^(?:` + r.re.String() + `)`)
			}
		}
		r.fp.supps = idx
	}
	return errors.Join(errs...)
}

// passesFP reports whether the match s[start:end] survives r's false-positive checks.
func (e *Engine) passesFP(r *rule, s string, start, end int, sc *scratch) bool {
	f, m := r.fp, s[start:end]
	for _, re := range f.ignore {
		if re.MatchString(m) {
			return false
		}
	}
	if !anyOf(m, f.startsWith, strings.HasPrefix) || !anyOf(m, f.endsWith, strings.HasSuffix) ||
		!anyOf(m, f.contains, strings.Contains) || (len(f.notContains) > 0 && anyOf(m, f.notContains, strings.Contains)) {
		return false
	}
	if f.wholeWord && (start > 0 && isWordByte(s[start-1]) || end < len(s) && isWordByte(s[end])) {
		return false
	}
	for _, si := range f.supps {
		if e.suppressed(si, s, start, end, sc) {
			return false
		}
	}
	if p := f.prox; p != nil {
		if len(p.negative) > 0 && keywordNear(s, start, end, p.negative, p.negDist, true, true, p.negWholeWord) {
			return false
		}
		if p.required && !keywordNear(s, start, end, p.keywords, p.dist, p.before, p.after, p.wholeWord) {
			return false
		}
	}
	return true
}

func (e *Engine) suppressed(si int, s string, start, end int, sc *scratch) bool {
	p := &e.supps[si]
	if _, ok := p.known[s[start:end]]; ok {
		return true
	}
	if len(p.prefix) > 0 {
		w := s[max(start-p.prefixDist, 0):start]
		for _, re := range p.prefix {
			if re.MatchString(w) {
				return true
			}
		}
	}
	if len(p.suffix) > 0 {
		w := s[end:min(end+p.suffixDist, len(s))]
		for _, re := range p.suffix {
			if re.MatchString(w) {
				return true
			}
		}
	}
	if len(p.keywords) > 0 && keywordNear(s, start, end, p.keywords, p.kwDist, true, true, p.kwWholeWord) {
		return true
	}
	if (p.inURL || p.inPath) && inStructure(s, start, p.inURL, p.inPath) {
		return true
	}
	if len(p.inside) > 0 {
		for _, z := range e.zones(si, s, sc) {
			if z.start <= start && end <= z.end {
				return true
			}
		}
	}
	return false
}

// zones returns the spans of suppression si's inside patterns in s, computed once per value.
func (e *Engine) zones(si int, s string, sc *scratch) []window {
	if sc.zoneOK[si] {
		return sc.zones[si]
	}
	p := &e.supps[si]
	zs := sc.zones[si][:0]
	for i, re := range p.inside {
		if lits := p.insideLits[i]; lits != nil && !containsAnyFold(s, lits) {
			continue
		}
		g := 2 * p.insideZone[i]
		for _, loc := range re.FindAllStringSubmatchIndex(s, -1) {
			if loc[g] >= 0 {
				zs = append(zs, window{loc[g], loc[g+1]})
			}
		}
	}
	sc.zones[si], sc.zoneOK[si] = zs, true
	return zs
}

// keywordNear reports whether a keyword occurs within dist bytes before start or after end. The
// match itself is not searched: a keyword inside it (order@shop.com) is not context.
func keywordNear(s string, start, end int, kws []string, dist int, before, after, wholeWord bool) bool {
	if before && findKeyword(s, max(start-dist, 0), start, kws, wholeWord) {
		return true
	}
	return after && findKeyword(s, end, min(end+dist, len(s)), kws, wholeWord)
}

// findKeyword reports whether one of kws (ASCII-lowercased) occurs wholly inside s[lo:hi],
// ignoring ASCII case. With wholeWord, its neighbours in s must not be word bytes.
func findKeyword(s string, lo, hi int, kws []string, wholeWord bool) bool {
	for _, kw := range kws {
		for i := lo; i+len(kw) <= hi; i++ {
			j := 0
			for j < len(kw) && lowerASCII(s[i+j]) == kw[j] {
				j++
			}
			if j < len(kw) {
				continue
			}
			if !wholeWord || ((i == 0 || !isWordByte(s[i-1])) && (i+len(kw) == len(s) || !isWordByte(s[i+len(kw)]))) {
				return true
			}
		}
	}
	return false
}

// inStructure reports whether position start lies in a URL after its scheme separator, or in a
// file path, within the whitespace/quote-delimited token around it.
func inStructure(s string, start int, url, path bool) bool {
	ts := start
	for ts > 0 && !isTokenBreak(s[ts-1]) {
		ts--
	}
	head := s[ts:start]
	if url {
		if i := strings.Index(head, "://"); i > 0 {
			return true
		}
	}
	if path {
		tok := s[ts:]
		looksPath := strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, "./") || strings.HasPrefix(tok, "../") ||
			strings.HasPrefix(tok, "~/") || len(tok) > 2 && tok[1] == ':' && tok[2] == '\\'
		if looksPath && strings.ContainsAny(head, `/\`) {
			return true
		}
	}
	return false
}

func isTokenBreak(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '"', '\'', '`', '<', '>':
		return true
	}
	return false
}

func anyOf(m string, lits []string, f func(string, string) bool) bool {
	if len(lits) == 0 {
		return true
	}
	for _, l := range lits {
		if f(m, l) {
			return true
		}
	}
	return false
}

func compileBounded(x string, maxPattern int) (*regexp.Regexp, error) {
	if len(x) > maxPattern {
		return nil, fmt.Errorf("is %d bytes, limit %d", len(x), maxPattern)
	}
	return regexp.Compile(x)
}

func distance(v, def int, name string) (int, error) {
	switch {
	case v < 0 || v > maxContextDistance:
		return 0, fmt.Errorf("%s %d: use 1-%d bytes", name, v, maxContextDistance)
	case v == 0:
		return def, nil
	}
	return v, nil
}

func wholeWordMode(m, name string) (bool, error) {
	switch m {
	case "", "whole_word":
		return true, nil
	case "substring":
		return false, nil
	}
	return false, fmt.Errorf("%s %q: use whole_word or substring", name, m)
}

func lowerAll(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		b := []byte(s)
		for i := range b {
			b[i] = lowerASCII(b[i])
		}
		out = append(out, string(b))
	}
	return out
}
