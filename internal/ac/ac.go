package ac

import (
	"sort"
	"strings"
)

// Pattern describes a literal byte pattern registered in the automaton.
type Pattern struct {
	Value    string
	Category string
	Rule     string
}

// Match records a non-overlapping replacement performed by ReplaceAll.
type Match struct {
	Pattern     Pattern
	Replacement string
}

type node struct {
	next map[byte]int
	fail int
	out  []int // indices into Matcher.patterns
}

// Matcher is an immutable, concurrency-safe byte-level Aho-Corasick automaton.
type Matcher struct {
	patterns []Pattern
	nodes    []node
}

// Build compiles patterns into an Aho-Corasick automaton. Empty patterns are ignored.
func Build(patterns []Pattern) *Matcher {
	m := &Matcher{
		nodes: []node{{}},
	}
	seen := make(map[string]bool, len(patterns))
	for _, p := range patterns {
		if p.Value == "" || seen[p.Value] {
			continue
		}
		seen[p.Value] = true
		idx := len(m.patterns)
		m.patterns = append(m.patterns, p)

		cur := 0
		for i := 0; i < len(p.Value); i++ {
			b := p.Value[i]
			if m.nodes[cur].next == nil {
				m.nodes[cur].next = make(map[byte]int, 4)
			}
			nxt, ok := m.nodes[cur].next[b]
			if !ok {
				nxt = len(m.nodes)
				m.nodes = append(m.nodes, node{})
				m.nodes[cur].next[b] = nxt
			}
			cur = nxt
		}
		m.nodes[cur].out = append(m.nodes[cur].out, idx)
	}

	if len(m.patterns) == 0 {
		return nil
	}

	// BFS to build failure and dictionary-output links.
	queue := make([]int, 0, len(m.nodes))
	for _, nxt := range m.nodes[0].next {
		m.nodes[nxt].fail = 0
		queue = append(queue, nxt)
	}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for b, nxt := range m.nodes[cur].next {
			f := m.nodes[cur].fail
			for f != 0 {
				if nf, ok := m.nodes[f].next[b]; ok {
					f = nf
					break
				}
				f = m.nodes[f].fail
			}
			if nf, ok := m.nodes[f].next[b]; ok && nf != nxt {
				m.nodes[nxt].fail = nf
			} else {
				m.nodes[nxt].fail = 0
			}
			if failOut := m.nodes[m.nodes[nxt].fail].out; len(failOut) > 0 {
				m.nodes[nxt].out = append(m.nodes[nxt].out, failOut...)
			}
			queue = append(queue, nxt)
		}
	}

	return m
}

// Len returns the number of compiled unique patterns.
func (m *Matcher) Len() int {
	if m == nil {
		return 0
	}
	return len(m.patterns)
}

type span struct {
	start  int
	end    int
	patIdx int
}

// ReplaceAll scans s in a single linear pass, picks non-overlapping
// longest-first matches, and replaces each accepted span via resolve.
// If resolve returns "" for a pattern, that pattern is skipped.
func (m *Matcher) ReplaceAll(s string, resolve func(Pattern) string) (string, []Match) {
	if m == nil || len(s) == 0 || len(m.patterns) == 0 {
		return s, nil
	}

	var hits []span
	cur := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		for cur != 0 {
			if nxt, ok := m.nodes[cur].next[b]; ok {
				cur = nxt
				goto matched
			}
			cur = m.nodes[cur].fail
		}
		if nxt, ok := m.nodes[0].next[b]; ok {
			cur = nxt
		}
	matched:
		if out := m.nodes[cur].out; len(out) > 0 {
			for _, patIdx := range out {
				plen := len(m.patterns[patIdx].Value)
				hits = append(hits, span{
					start:  i - plen + 1,
					end:    i + 1,
					patIdx: patIdx,
				})
			}
		}
	}

	if len(hits) == 0 {
		return s, nil
	}

	// Longest pattern first, then leftmost start position.
	if len(hits) > 1 {
		sort.Slice(hits, func(i, j int) bool {
			li := hits[i].end - hits[i].start
			lj := hits[j].end - hits[j].start
			if li != lj {
				return li > lj
			}
			return hits[i].start < hits[j].start
		})
	}

	accepted := make([]span, 0, len(hits))
	for _, h := range hits {
		overlaps := false
		for _, a := range accepted {
			if h.start < a.end && h.end > a.start {
				overlaps = true
				break
			}
		}
		if !overlaps {
			accepted = append(accepted, h)
		}
	}

	if len(accepted) > 1 {
		sort.Slice(accepted, func(i, j int) bool {
			return accepted[i].start < accepted[j].start
		})
	}

	var b strings.Builder
	b.Grow(len(s))
	matches := make([]Match, 0, len(accepted))
	pos := 0
	for _, a := range accepted {
		p := m.patterns[a.patIdx]
		rep := resolve(p)
		if rep == "" {
			continue
		}
		b.WriteString(s[pos:a.start])
		b.WriteString(rep)
		pos = a.end
		matches = append(matches, Match{Pattern: p, Replacement: rep})
	}
	if len(matches) == 0 {
		return s, nil
	}
	b.WriteString(s[pos:])
	return b.String(), matches
}
