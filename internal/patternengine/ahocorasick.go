package patternengine

// acMatcher is an Aho-Corasick automaton compiled to a dense DFA over a compressed alphabet.
// Input bytes are ASCII-lowercased through the class table, so one pass finds every rule literal
// regardless of case. Bytes that occur in no literal share class 0, which keeps the transition
// table small enough to stay in cache.
type acMatcher struct {
	classOf [256]uint8
	nclass  int
	// delta[base(state)+class] is base(next), where base(state) = state*nclass, premultiplied so
	// the per-byte dependency chain is load+add+load. It is stored as ^base (negative) when the
	// next state emits at least one rule, so the hot loop tests for output with a sign check.
	delta []int32
	out   [][]uint16 // rule indexes emitted by each state, including its fail chain
}

func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func newACMatcher(literals []string, ruleOf []uint16) *acMatcher {
	m := &acMatcher{}

	// Alphabet: one class per distinct byte used by any literal, plus class 0 for the rest.
	var used [256]bool
	for _, lit := range literals {
		for i := 0; i < len(lit); i++ {
			used[lit[i]] = true
		}
	}
	var classOfLower [256]uint8
	m.nclass = 1
	for b := 0; b < 256; b++ {
		if used[b] {
			classOfLower[b] = uint8(m.nclass)
			m.nclass++
		}
	}
	for b := 0; b < 256; b++ {
		m.classOf[b] = classOfLower[lowerASCII(byte(b))]
	}

	// Trie.
	type node struct {
		next map[uint8]int32
		out  []uint16
	}
	nodes := []node{{next: map[uint8]int32{}}}
	for i, lit := range literals {
		s := int32(0)
		for j := 0; j < len(lit); j++ {
			c := classOfLower[lit[j]]
			nx, ok := nodes[s].next[c]
			if !ok {
				nx = int32(len(nodes))
				nodes = append(nodes, node{next: map[uint8]int32{}})
				nodes[s].next[c] = nx
			}
			s = nx
		}
		nodes[s].out = append(nodes[s].out, ruleOf[i])
	}

	// BFS: fail links folded directly into a full transition table.
	n := len(nodes)
	m.delta = make([]int32, n*m.nclass)
	m.out = make([][]uint16, n)
	fail := make([]int32, n)
	queue := make([]int32, 0, n)
	for c := 0; c < m.nclass; c++ {
		if nx, ok := nodes[0].next[uint8(c)]; ok {
			m.delta[c] = nx
			queue = append(queue, nx)
		}
	}
	m.out[0] = nodes[0].out
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		m.out[s] = mergeRules(nodes[s].out, m.out[fail[s]])
		for c := 0; c < m.nclass; c++ {
			if nx, ok := nodes[s].next[uint8(c)]; ok {
				fail[nx] = m.delta[int(fail[s])*m.nclass+c]
				m.delta[int(s)*m.nclass+c] = nx
				queue = append(queue, nx)
			} else {
				m.delta[int(s)*m.nclass+c] = m.delta[int(fail[s])*m.nclass+c]
			}
		}
	}
	for i, nx := range m.delta {
		base := nx * int32(m.nclass)
		if len(m.out[nx]) > 0 {
			base = ^base
		}
		m.delta[i] = base
	}
	return m
}

func mergeRules(a, b []uint16) []uint16 {
	if len(b) == 0 {
		return a
	}
	out := append([]uint16(nil), a...)
	for _, r := range b {
		dup := false
		for _, x := range out {
			if x == r {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, r)
		}
	}
	return out
}

// scan marks in cand every rule whose literal occurs in s and reports whether s has a non-ASCII byte.
func (m *acMatcher) scan(s string, cand []uint64) (nonASCII bool) {
	var st int32 // premultiplied state base
	var or byte
	delta, nclass := m.delta, int32(m.nclass)
	for i := 0; i < len(s); i++ {
		b := s[i]
		or |= b
		st = delta[st+int32(m.classOf[b])]
		if st < 0 {
			st = ^st
			for _, r := range m.out[st/nclass] {
				cand[r>>6] |= 1 << (r & 63)
			}
		}
	}
	return or >= 0x80
}
