package rules

// Prefilter finds, in one pass over a line, which rules have one of their keywords in it.
// It is an Aho–Corasick automaton over all keywords, compiled to a full transition table, so
// each byte costs one table lookup. With about a hundred rules this replaces a hundred
// substring searches per line; the regexes then run only for rules that can match.
type Prefilter struct {
	// Bytes that occur in no keyword all behave alike, so the table has one column per byte
	// class instead of 256: class[b] is the column of byte b, and the table stays small enough
	// to sit in the CPU cache.
	class  [256]uint8
	width  int32
	table  []int32 // table[state*width + class] = next*width, complemented if keywords end there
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
	// compress: class 0 for bytes in no keyword, then one class per keyword byte
	used := [256]bool{}
	for _, r := range rs {
		for _, k := range r.Keywords {
			for j := 0; j < len(k); j++ {
				used[k[j]] = true
			}
		}
	}
	p.width = 1
	for b := 0; b < 256; b++ {
		if used[b] {
			p.class[b] = uint8(p.width)
			p.width++
		}
	}
	// ASCII case folding happens here, so lines need no strings.ToLower before the scan
	for b := 'A'; b <= 'Z'; b++ {
		p.class[b] = p.class[b+('a'-'A')]
	}
	rep := make([]int, p.width) // a byte standing for each class
	for b := 255; b >= 0; b-- {
		if b < 'A' || b > 'Z' {
			rep[p.class[b]] = b
		}
	}
	p.table = make([]int32, int32(len(p.delta))*p.width)
	for s := range p.delta {
		for c := int32(0); c < p.width; c++ {
			// entries hold the next state's row offset; a state where keywords end is
			// stored complemented (negative), so the scan tests one sign per byte
			n := p.delta[s][rep[c]]
			v := n * p.width
			if p.out[n] != nil {
				v = ^v
			}
			p.table[int32(s)*p.width+c] = v
		}
	}
	p.delta = nil
	return p
}

// Candidates returns the rules worth running on a line, each once, in rule order. Keywords
// match regardless of ASCII case.
// seen is scratch space reused between calls (len(seen) >= number of rules).
func (p *Prefilter) Candidates(lower string, seen []bool) []*Rule {
	var hits []int32
	off := int32(0)
	table, class := p.table, &p.class
	for i := 0; i < len(lower); i++ {
		v := table[off+int32(class[lower[i]])]
		if v < 0 {
			v = ^v
			hits = append(hits, p.out[v/p.width]...)
		}
		off = v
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
