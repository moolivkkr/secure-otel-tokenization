package patternengine

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math/bits"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// Scope is where in the telemetry a value came from; rules apply only to their scopes.
type Scope uint8

const (
	ScopeAttributes Scope = 1 << iota
	ScopeLogBody
	ScopeSpanName
	ScopeSpanEvents
	scopeAll = ScopeAttributes | ScopeLogBody | ScopeSpanName | ScopeSpanEvents
)

var scopeNames = map[string]Scope{
	"attributes":  ScopeAttributes,
	"log_body":    ScopeLogBody,
	"span_name":   ScopeSpanName,
	"span_events": ScopeSpanEvents,
}

type Action uint8

const (
	ActionMask Action = iota
	ActionHash
	ActionTokenize
)

// Tokenizer replaces a matched value with a reversible token (FR-TOKEN). class is the rule's
// data class (RuleSpec.Class, defaulting to the rule id); it selects the keys.
type Tokenizer interface {
	Tokenize(ruleID, class, value string) (string, error)
}

// Options are runtime inputs that must not come from a rule pack file.
type Options struct {
	// HashKey keys the HMAC for action: hash. Held in memory only (NFR-SEC-01). When nil and a rule
	// uses hash, a random per-process key is generated: hashes are then stable within one process
	// but not across restarts or agents.
	HashKey   []byte
	Tokenizer Tokenizer
	// MaxRules and MaxPatternLen bound what a rule pack can make the agent compile. Zero = default.
	MaxRules      int
	MaxPatternLen int
	// Protect, when set, marks spans no rule may touch: matches overlapping a Protect match are
	// dropped. Used to leave existing tokens alone, so a value is never tokenized or masked twice.
	Protect *regexp.Regexp
}

const (
	defaultMaxRules      = 1000
	defaultMaxPatternLen = 4096
)

type rule struct {
	id          string
	re          *regexp.Regexp
	secretGroup int // capture group index to redact; 0 = whole match
	// anchored is ^(?:regex), used to retry inside a match its validator or false-positive
	// checks rejected (rules with either only). Without it, "qty 42 4111 1111 1111 1111" could match "42 4111…" as one
	// candidate, fail Luhn, and leave the real card number in cleartext.
	anchored    *regexp.Regexp
	validate    validator
	action      Action
	replacement string
	class       string
	scopes      Scope
	pf          prefilter
	runGroup    int       // index into Engine.runGroups, -1 if none
	fp          *fpChecks // false-positive checks after the regex; nil if none
}

// Engine is immutable after Compile and safe for concurrent use.
type Engine struct {
	rules      []rule
	words      int // uint64 words in a rule bitset
	scopeMask  map[Scope][]uint64
	noLiteral  []uint64 // rules not gated by the literal scan
	classRules []uint16
	runGroups  []runGroup
	// groupMask[b] has bit g set when byte b is in run group g's alphabet (groups 0..63), so one
	// pass over the value tracks the runs of up to 64 alphabets at once.
	groupMask  [256]uint64
	foldUnsafe []uint64
	ac         *acMatcher
	minLenAny  int

	allowLiteral map[string]struct{}
	allowRegex   []*regexp.Regexp
	supps        []suppression

	hashPool  sync.Pool
	tokenizer Tokenizer
	scratch   sync.Pool

	protect     *regexp.Regexp
	protectLits []string // necessary literals of protect; nil = always evaluate

	noPrefilter bool // tests only: run every in-scope rule, to prove the prefilter changes nothing
}

// runGroup holds rules that share a run alphabet, so one pass finds the runs for all of them.
type runGroup struct {
	in      [256]bool
	rules   []uint16
	minNeed int // smallest minLen in the group: shorter runs cannot hold any group rule's match
}

// window is a half-open byte range [start, end) of the value.
type window struct{ start, end int }

type span struct {
	start, end int
	rule       uint16
}

type scratch struct {
	cand  []uint64
	spans []span
	runs  [][]window // per run group, valid when runOK[g]
	runOK []bool
	// zones holds each suppression's inside-pattern spans in the current value, valid when
	// zoneOK[i]; computed only when a match needs them.
	zones  [][]window
	zoneOK []bool
	st     *Stats
}

// Stats accumulates per-call counters for metrics (FR-REDACT-04). It never holds matched values.
// A Stats is not safe for concurrent use; give each goroutine its own and merge.
type Stats struct {
	Matches      []uint64 // indexed like RuleIDs()
	BytesScanned uint64
	ValuesHit    uint64
	RegexRuns    uint64 // rules that passed the prefilter and ran their regex
	// TokenizeErrors counts values that were masked because tokenization failed (fail closed).
	TokenizeErrors uint64
	// Suppressed counts candidate matches dropped by false-positive checks, indexed like RuleIDs().
	Suppressed []uint64
}

// NewStats returns a Stats sized for e.
func (e *Engine) NewStats() *Stats {
	return &Stats{Matches: make([]uint64, len(e.rules)), Suppressed: make([]uint64, len(e.rules))}
}

// RuleIDs returns rule ids in index order.
func (e *Engine) RuleIDs() []string {
	ids := make([]string, len(e.rules))
	for i := range e.rules {
		ids[i] = e.rules[i].id
	}
	return ids
}

// RuleActions returns each rule's action in index order.
func (e *Engine) RuleActions() []Action {
	as := make([]Action, len(e.rules))
	for i := range e.rules {
		as[i] = e.rules[i].action
	}
	return as
}

// RuleClasses returns each rule's data class in index order.
func (e *Engine) RuleClasses() []string {
	cs := make([]string, len(e.rules))
	for i := range e.rules {
		cs[i] = e.rules[i].class
	}
	return cs
}

// Compile validates and compiles rule packs into an Engine.
func Compile(packs []*RulePack, opts Options) (*Engine, error) {
	maxRules := cmpOr(opts.MaxRules, defaultMaxRules)
	maxPattern := cmpOr(opts.MaxPatternLen, defaultMaxPatternLen)

	e := &Engine{allowLiteral: map[string]struct{}{}, tokenizer: opts.Tokenizer, scopeMask: map[Scope][]uint64{}}
	if opts.Protect != nil {
		e.protect = opts.Protect
		if ast, err := syntax.Parse(opts.Protect.String(), syntax.Perl); err == nil {
			if lits, unsafe, ok := requiredLiterals(ast); ok && !unsafe {
				e.protectLits = lits
			}
		}
	}
	seen := map[string]bool{}
	var errs []error
	var specs []RuleSpec
	suppSeen := map[string]bool{}
	for _, p := range packs {
		specs = append(specs, p.Rules...)
		for _, ss := range p.Suppressions {
			sp, err := compileSuppression(ss, maxPattern)
			if err == nil && suppSeen[ss.ID] {
				err = errors.New("duplicate suppression id")
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("pack %s: suppression %q: %w", p.Name, ss.ID, err))
				continue
			}
			suppSeen[ss.ID] = true
			e.supps = append(e.supps, sp)
		}
		for _, a := range p.Allow {
			switch {
			case a.Literal != "" && a.Regex == "":
				e.allowLiteral[a.Literal] = struct{}{}
			case a.Regex != "" && a.Literal == "":
				re, err := regexp.Compile(`^(?:` + a.Regex + `)$`)
				if err != nil {
					errs = append(errs, fmt.Errorf("pack %s: allow regex %q: %w", p.Name, a.Regex, err))
					continue
				}
				e.allowRegex = append(e.allowRegex, re)
			default:
				errs = append(errs, fmt.Errorf("pack %s: allow entry needs exactly one of literal or regex", p.Name))
			}
		}
	}
	if len(specs) == 0 {
		return nil, errors.New("no rules")
	}
	if len(specs) > maxRules {
		return nil, fmt.Errorf("%d rules exceeds the limit of %d", len(specs), maxRules)
	}

	needHash := false
	var kept []RuleSpec
	for _, s := range specs {
		r, err := compileRule(s, maxPattern)
		if err == nil && seen[s.ID] {
			err = errors.New("duplicate rule id")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", s.ID, err))
			continue
		}
		if r.action == ActionTokenize && opts.Tokenizer == nil {
			errs = append(errs, fmt.Errorf("rule %q: action tokenize needs a tokenizer", s.ID))
			continue
		}
		needHash = needHash || r.action == ActionHash
		seen[s.ID] = true
		e.rules = append(e.rules, r)
		kept = append(kept, s)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if err := e.linkSuppressions(kept); err != nil {
		return nil, err
	}

	e.words = (len(e.rules) + 63) / 64
	for sc := Scope(1); sc <= ScopeSpanEvents; sc <<= 1 {
		e.scopeMask[sc] = make([]uint64, e.words)
	}
	e.noLiteral = make([]uint64, e.words)
	e.foldUnsafe = make([]uint64, e.words)
	var lits []string
	var litRule []uint16
	e.minLenAny = 1 << 30
	for i := range e.rules {
		r := &e.rules[i]
		for sc := Scope(1); sc <= ScopeSpanEvents; sc <<= 1 {
			if r.scopes&sc != 0 {
				setBit(e.scopeMask[sc], i)
			}
		}
		e.minLenAny = min(e.minLenAny, r.pf.minLen)
		switch r.pf.kind {
		case filterLiteral:
			for _, l := range r.pf.literals {
				lits = append(lits, l)
				litRule = append(litRule, uint16(i))
			}
			if r.pf.foldUnsafe {
				setBit(e.foldUnsafe, i)
			}
		case filterClass:
			if !r.pf.hasRun { // a run filter already implies the class condition, more strictly
				e.classRules = append(e.classRules, uint16(i))
			}
			setBit(e.noLiteral, i)
		default:
			setBit(e.noLiteral, i)
		}
		r.runGroup = -1
		if r.pf.hasRun {
			r.runGroup = e.addToRunGroup(r.pf.run, uint16(i), r.pf.minLen)
		}
	}
	if len(lits) > 0 {
		e.ac = newACMatcher(lits, litRule)
	}

	if needHash {
		key := opts.HashKey
		if key == nil {
			key = make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				return nil, fmt.Errorf("generate hash key: %w", err)
			}
		} else {
			key = slices.Clone(key)
		}
		e.hashPool.New = func() any { return hmac.New(sha256.New, key) }
	}
	for gi := range min(len(e.runGroups), 64) {
		for b := range 256 {
			if e.runGroups[gi].in[b] {
				e.groupMask[b] |= 1 << gi
			}
		}
	}
	words, groups, supps := e.words, len(e.runGroups), len(e.supps)
	e.scratch.New = func() any {
		return &scratch{cand: make([]uint64, words), runs: make([][]window, groups), runOK: make([]bool, groups),
			zones: make([][]window, supps), zoneOK: make([]bool, supps)}
	}
	return e, nil
}

func (e *Engine) addToRunGroup(run byteSet, idx uint16, minLen int) int {
	var in [256]bool
	for b := range 256 {
		in[b] = run[b>>6]&(1<<(b&63)) != 0
	}
	for i := range e.runGroups {
		if g := &e.runGroups[i]; g.in == in {
			g.rules = append(g.rules, idx)
			g.minNeed = min(g.minNeed, minLen)
			return i
		}
	}
	e.runGroups = append(e.runGroups, runGroup{in: in, rules: []uint16{idx}, minNeed: minLen})
	return len(e.runGroups) - 1
}

// findRuns appends every maximal run of g's alphabet at least g.minNeed bytes long.
func (g *runGroup) findRuns(s string, out []window) []window {
	start := -1
	for i := 0; i < len(s); i++ {
		if g.in[s[i]] {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			if i-start >= g.minNeed {
				out = append(out, window{start, i})
			}
			start = -1
		}
	}
	if start >= 0 && len(s)-start >= g.minNeed {
		out = append(out, window{start, len(s)})
	}
	return out
}

// findRunsMulti is findRuns for every group in live at once. Per byte it does one table load and
// one compare; only bytes where some group's run starts or ends take the slow path.
func (e *Engine) findRunsMulti(s string, live uint64, runs [][]window) {
	var start [64]int32
	var prev uint64
	for i := 0; i < len(s); i++ {
		cur := e.groupMask[s[i]] & live
		if cur == prev {
			continue
		}
		for began := cur &^ prev; began != 0; began &= began - 1 {
			start[bits.TrailingZeros64(began)] = int32(i)
		}
		for ended := prev &^ cur; ended != 0; ended &= ended - 1 {
			g := bits.TrailingZeros64(ended)
			if i-int(start[g]) >= e.runGroups[g].minNeed {
				runs[g] = append(runs[g], window{int(start[g]), i})
			}
		}
		prev = cur
	}
	for ; prev != 0; prev &= prev - 1 {
		g := bits.TrailingZeros64(prev)
		if len(s)-int(start[g]) >= e.runGroups[g].minNeed {
			runs[g] = append(runs[g], window{int(start[g]), len(s)})
		}
	}
}

// containsAnyFold reports whether w contains one of lits (ASCII-lowercased) ignoring ASCII case.
// Candidate positions come from IndexByte on the first byte's two cases, so most of w is skipped
// at memchr speed.
func containsAnyFold(w string, lits []string) bool {
	for _, l := range lits {
		if len(l) == 0 {
			return true
		}
		lo, up := l[0], l[0]
		if lo >= 'a' && lo <= 'z' {
			up = lo - ('a' - 'A')
		}
		for i := 0; i+len(l) <= len(w); i++ {
			k := strings.IndexByte(w[i:], lo)
			if up != lo {
				if ku := strings.IndexByte(w[i:], up); ku >= 0 && (k < 0 || ku < k) {
					k = ku
				}
			}
			if k < 0 {
				break
			}
			i += k
			if i+len(l) > len(w) {
				break
			}
			j := 1
			for j < len(l) && lowerASCII(w[i+j]) == l[j] {
				j++
			}
			if j == len(l) {
				return true
			}
		}
	}
	return false
}

func longestWindow(ws []window) int {
	n := 0
	for _, w := range ws {
		n = max(n, w.end-w.start)
	}
	return n
}

func compileRule(s RuleSpec, maxPattern int) (rule, error) {
	r := rule{id: s.ID, class: s.Class}
	if r.class == "" {
		r.class = s.ID
	}
	if !validClass(r.class) {
		return r, fmt.Errorf("class %q: use 1-32 of [a-z0-9_-]", r.class)
	}
	if s.ID == "" {
		return r, errors.New("missing id")
	}
	if s.Regex == "" {
		return r, errors.New("missing regex")
	}
	if len(s.Regex) > maxPattern {
		return r, fmt.Errorf("regex is %d bytes, limit %d", len(s.Regex), maxPattern)
	}
	var err error
	if r.re, err = regexp.Compile(s.Regex); err != nil {
		return r, err
	}
	if g := r.re.SubexpIndex("secret"); g > 0 {
		r.secretGroup = g
	}
	ast, err := syntax.Parse(s.Regex, syntax.Perl)
	if err != nil {
		return r, err
	}
	r.pf = buildPrefilter(ast)
	if r.pf.minLen == 0 {
		return r, errors.New("regex can match the empty string")
	}
	if r.validate, err = newValidator(s.Validator, s.MinEntropy); err != nil {
		return r, err
	}
	if r.fp, err = compileFP(s, maxPattern); err != nil {
		return r, err
	}
	if r.validate != nil || r.fp != nil {
		if r.anchored, err = regexp.Compile(`^(?:` + s.Regex + `)`); err != nil {
			return r, err
		}
	}
	switch s.Action {
	case "", "mask":
		r.action = ActionMask
		r.replacement = s.Replacement
		if r.replacement == "" {
			r.replacement = "[REDACTED:" + s.ID + "]"
		}
	case "hash":
		r.action = ActionHash
	case "tokenize":
		r.action = ActionTokenize
	default:
		return r, fmt.Errorf("unknown action %q", s.Action)
	}
	if s.Replacement != "" && r.action != ActionMask {
		return r, errors.New("replacement only applies to action mask")
	}
	if r.scopes, err = parseScopes(s.Scope); err != nil {
		return r, err
	}
	return r, nil
}

func parseScopes(names []string) (Scope, error) {
	if len(names) == 0 {
		return scopeAll, nil
	}
	var s Scope
	for _, n := range names {
		sc, ok := scopeNames[n]
		if !ok {
			return 0, fmt.Errorf("unknown scope %q", n)
		}
		s |= sc
	}
	return s, nil
}

func setBit(b []uint64, i int)       { b[i>>6] |= 1 << (uint(i) & 63) }
func clearBit(b []uint64, i int)     { b[i>>6] &^= 1 << (uint(i) & 63) }
func testBit(b []uint64, i int) bool { return b[i>>6]&(1<<(uint(i)&63)) != 0 }

func cmpOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// Redact returns s with every validated, non-allow-listed match replaced, and whether anything
// changed. st may be nil.
func (e *Engine) Redact(s string, scope Scope, st *Stats) (string, bool) {
	if st != nil {
		st.BytesScanned += uint64(len(s))
	}
	mask := e.scopeMask[scope]
	if mask == nil || (len(s) < e.minLenAny && !e.noPrefilter) {
		return s, false
	}
	sc := e.scratch.Get().(*scratch)
	defer e.scratch.Put(sc)
	cand := sc.cand
	clear(cand)
	clear(sc.zoneOK)
	sc.st = st

	// Stage 1: one pass over the value evaluates every literal prefilter.
	nonASCII := false
	if e.ac != nil {
		nonASCII = e.ac.scan(s, cand)
	}
	for w := range cand {
		cand[w] |= e.noLiteral[w]
		if nonASCII {
			cand[w] |= e.foldUnsafe[w]
		}
	}
	if e.noPrefilter {
		for w := range cand {
			cand[w] = ^uint64(0)
		}
	} else {
		e.applyRunAndClassFilters(s, sc, mask)
	}

	// Stage 2: run only the candidate rules' regexes.
	spans := sc.spans[:0]
	for w := range cand {
		word := cand[w] & mask[w]
		for word != 0 {
			i := w*64 + bits.TrailingZeros64(word)
			word &= word - 1
			r := &e.rules[i]
			if len(s) < r.pf.minLen && !e.noPrefilter {
				continue
			}
			if st != nil {
				st.RegexRuns++
			}
			if !e.noPrefilter && r.pf.windowable() && sc.runOK[r.runGroup] {
				// A match lies in one window and contains one of the rule's literals, so a window
				// without a literal cannot match (fold-unsafe rules on non-ASCII values excepted).
				litCheck := r.pf.kind == filterLiteral && !(r.pf.foldUnsafe && nonASCII)
				for _, w := range sc.runs[r.runGroup] {
					if w.end-w.start >= r.pf.minLen && (!litCheck || containsAnyFold(s[w.start:w.end], r.pf.literals)) {
						spans = e.collect(r, uint16(i), s, max(w.start-1, 0), min(w.end+1, len(s)), spans, sc)
					}
				}
			} else {
				spans = e.collect(r, uint16(i), s, 0, len(s), spans, sc)
			}
		}
	}
	if len(spans) > 0 && e.protect != nil {
		spans = e.dropProtected(s, spans)
	}
	sc.spans = spans
	if len(spans) == 0 {
		return s, false
	}

	// Stage 3: resolve overlaps and rewrite once. Overlapping spans form a cluster; the winner is
	// the earliest start, then longest, then rule order. A cluster is never partly left in
	// cleartext, and a secret never ends up inside a revealable token:
	//   - any mask/hash span in the cluster: the first one replaces the cluster's whole extent
	//     (postgres://u:pw@db.example.com: url-credentials beats email, which would tokenize pw);
	//   - only tokenize spans: the winner is tokenized when it covers the extent, otherwise the
	//     extent is masked (tokenizing it would put another class's value under the winner's keys).
	slices.SortFunc(spans, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		if a.end != b.end {
			return b.end - a.end
		}
		return int(a.rule) - int(b.rule)
	})
	var out strings.Builder
	out.Grow(len(s))
	prev := 0
	for i := 0; i < len(spans); {
		win, end, masker := spans[i], spans[i].end, -1
		j := i
		for ; j < len(spans) && spans[j].start < end; j++ {
			end = max(end, spans[j].end)
			if masker < 0 && e.rules[spans[j].rule].action != ActionTokenize {
				masker = j
			}
		}
		out.WriteString(s[prev:win.start])
		rule := win.rule
		switch {
		case masker >= 0:
			rule = spans[masker].rule
			out.WriteString(e.replace(&e.rules[rule], s[win.start:end], st))
		case end == win.end:
			out.WriteString(e.replace(&e.rules[rule], s[win.start:end], st))
		default:
			out.WriteString("[REDACTED:")
			out.WriteString(e.rules[rule].id)
			out.WriteString("]")
		}
		if st != nil {
			st.Matches[rule]++
		}
		prev, i = end, j
	}
	out.WriteString(s[prev:])
	if st != nil {
		st.ValuesHit++
	}
	return out.String(), true
}

// applyRunAndClassFilters clears candidates whose run or byte-class condition fails on s.
func (e *Engine) applyRunAndClassFilters(s string, sc *scratch, mask []uint64) {
	cand := sc.cand
	clear(sc.runOK)
	var live uint64 // groups 0..63 that need runs, found together in one pass
	for gi := range e.runGroups {
		g := &e.runGroups[gi]
		isLive := false
		for _, ri := range g.rules {
			if testBit(cand, int(ri)) && testBit(mask, int(ri)) {
				isLive = true
				break
			}
		}
		if !isLive {
			continue
		}
		sc.runs[gi] = sc.runs[gi][:0]
		sc.runOK[gi] = true
		if gi < 64 {
			live |= 1 << gi
		} else {
			sc.runs[gi] = g.findRuns(s, sc.runs[gi])
		}
	}
	if live != 0 {
		e.findRunsMulti(s, live, sc.runs)
	}
	for gi := range e.runGroups {
		if !sc.runOK[gi] {
			continue
		}
		g := &e.runGroups[gi]
		longest := longestWindow(sc.runs[gi])
		for _, ri := range g.rules {
			if e.rules[ri].pf.minLen > longest {
				clearBit(cand, int(ri))
			}
		}
	}
	if len(e.classRules) > 0 {
		var present byteSet
		for i := 0; i < len(s); i++ {
			present.add(s[i])
		}
		for _, ri := range e.classRules {
			if !present.intersects(&e.rules[ri].pf.class) {
				clearBit(cand, int(ri))
			}
		}
	}
}

// collect appends r's accepted matches within s[lo:hi], as offsets into s.
func (e *Engine) collect(r *rule, idx uint16, s string, lo, hi int, spans []span, sc *scratch) []span {
	sub := s[lo:hi]
	g := 2 * r.secretGroup
	var locs [][]int
	if r.secretGroup == 0 {
		locs = r.re.FindAllStringIndex(sub, -1)
	} else {
		locs = r.re.FindAllStringSubmatchIndex(sub, -1)
	}
	for _, loc := range locs {
		if loc[g] < 0 || loc[g] == loc[g+1] {
			continue
		}
		if e.accept(r, idx, s, lo+loc[g], lo+loc[g+1], sc) {
			spans = append(spans, span{lo + loc[g], lo + loc[g+1], idx})
		} else if r.anchored != nil && !e.allowed(sub[loc[g]:loc[g+1]]) {
			spans = e.retryInside(r, idx, s, sub, lo, loc[0], loc[1], spans, sc)
		}
	}
	return spans
}

// retryInside looks for a validated match starting strictly inside a rejected match [a, b).
// FindAll resumes after b, so without this a valid value that a longer invalid candidate
// swallowed would be missed. Only starts preceded by a non-word byte are tried: there, matching
// ^(?:re) against the rest of sub sees the same \b context as a search over the whole of sub.
func (e *Engine) retryInside(r *rule, idx uint16, s, sub string, lo, a, b int, spans []span, sc *scratch) []span {
	g := 2 * r.secretGroup
	for p := a + 1; p < b; p++ {
		if isWordByte(sub[p-1]) || !utf8.RuneStart(sub[p]) {
			continue
		}
		loc := r.anchored.FindStringSubmatchIndex(sub[p:])
		if loc == nil || loc[g] < 0 || loc[g] == loc[g+1] {
			continue
		}
		if e.accept(r, idx, s, lo+p+loc[g], lo+p+loc[g+1], sc) {
			spans = append(spans, span{lo + p + loc[g], lo + p + loc[g+1], idx})
			p += loc[1] - 1 // continue after this match
		}
	}
	return spans
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// allowed reports whether m is allow-listed (then a retry inside it would be pointless).
func (e *Engine) allowed(m string) bool {
	if _, ok := e.allowLiteral[m]; ok {
		return true
	}
	for _, re := range e.allowRegex {
		if re.MatchString(m) {
			return true
		}
	}
	return false
}

// accept reports whether the candidate s[start:end] of rule idx is a real match: validated, not
// allow-listed, and past the rule's false-positive checks.
func (e *Engine) accept(r *rule, idx uint16, s string, start, end int, sc *scratch) bool {
	m := s[start:end]
	if r.validate != nil && !r.validate(m) {
		return false
	}
	if e.allowed(m) {
		return false
	}
	if r.fp != nil && !e.passesFP(r, s, start, end, sc) {
		if sc.st != nil {
			sc.st.Suppressed[idx]++
		}
		return false
	}
	return true
}

func (e *Engine) replace(r *rule, m string, st *Stats) string {
	switch r.action {
	case ActionHash:
		h := e.hashPool.Get().(hash.Hash)
		h.Reset()
		h.Write([]byte(m))
		var sum [sha256.Size]byte
		h.Sum(sum[:0])
		e.hashPool.Put(h)
		return "[HMAC:" + r.id + ":" + hex.EncodeToString(sum[:16]) + "]"
	case ActionTokenize:
		tok, err := e.tokenizer.Tokenize(r.id, r.class, m)
		if err != nil {
			// Fail closed: never let the raw value through because tokenization failed.
			if st != nil {
				st.TokenizeErrors++
			}
			return "[REDACTED:" + r.id + "]"
		}
		return tok
	}
	return r.replacement
}

func validClass(c string) bool {
	if len(c) == 0 || len(c) > 32 {
		return false
	}
	for i := 0; i < len(c); i++ {
		if b := c[i]; !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

// dropProtected removes spans that overlap a protected span (e.g. an existing token).
func (e *Engine) dropProtected(s string, spans []span) []span {
	if e.protectLits != nil && !containsAnyFold(s, e.protectLits) {
		return spans
	}
	prot := e.protect.FindAllStringIndex(s, -1)
	if len(prot) == 0 {
		return spans
	}
	out := spans[:0]
	for _, sp := range spans {
		overlaps := false
		for _, p := range prot {
			if sp.start < p[1] && p[0] < sp.end {
				overlaps = true
				break
			}
		}
		if !overlaps {
			out = append(out, sp)
		}
	}
	return out
}
