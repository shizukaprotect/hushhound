package rules

// Prefilter finds, in one pass over a line, which rules have one of their keywords in it.
// It is an Aho–Corasick automaton over all keywords, compiled to a full transition table, so
// each byte costs one table lookup. With about a hundred rules this replaces a hundred
// substring searches per line; the regexes then run only for rules that can match.
type Prefilter struct {
	delta  [][256]int32
	out    [][]int32 // rule indices whose keyword ends in this state (suffixes merged in)
	always []int32   // rules without keywords run on every line
	rules  []*Rule
}

// NewPrefilter builds the automaton for the rules' lowercase keywords.
func NewPrefilter(rs []*Rule) *Prefilter {
	const none = -1
	p := &Prefilter{rules: rs}
	newState := func() int32 {
		var row [256]int32
		for i := range row {
			row[i] = none
		}
		p.delta = append(p.delta, row)
		p.out = append(p.out, nil)
		return int32(len(p.delta) - 1)
	}
	newState() // root
	for i, r := range rs {
		if len(r.Keywords) == 0 {
			p.always = append(p.always, int32(i))
			continue
		}
		for _, k := range r.Keywords {
			s := int32(0)
			for j := 0; j < len(k); j++ {
				c := k[j]
				if p.delta[s][c] == none {
					n := newState()
					p.delta[s][c] = n
				}
				s = p.delta[s][c]
			}
			p.out[s] = append(p.out[s], int32(i))
		}
	}
	// breadth-first, filling the missing transitions from each state's fail state
	fail := make([]int32, len(p.delta))
	var queue []int32
	for c := 0; c < 256; c++ {
		if n := p.delta[0][c]; n == none {
			p.delta[0][c] = 0
		} else {
			fail[n] = 0
			queue = append(queue, n)
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		p.out[s] = append(p.out[s], p.out[fail[s]]...)
		for c := 0; c < 256; c++ {
			if n := p.delta[s][c]; n == none {
				p.delta[s][c] = p.delta[fail[s]][c]
			} else {
				fail[n] = p.delta[fail[s]][c]
				queue = append(queue, n)
			}
		}
	}
	return p
}

// Candidates returns the rules worth running on a lowercase line, each once, in rule order.
// seen is scratch space reused between calls (len(seen) >= number of rules).
func (p *Prefilter) Candidates(lower string, seen []bool) []*Rule {
	var hits []int32
	s := int32(0)
	for i := 0; i < len(lower); i++ {
		s = p.delta[s][lower[i]]
		if o := p.out[s]; o != nil {
			hits = append(hits, o...)
		}
	}
	if len(hits) == 0 && len(p.always) == 0 {
		return nil
	}
	hits = append(hits, p.always...)
	for _, h := range hits {
		seen[h] = true
	}
	var out []*Rule
	for i := range p.rules {
		if seen[i] {
			out = append(out, p.rules[i])
			seen[i] = false
		}
	}
	return out
}
