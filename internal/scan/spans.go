package scan

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// A line of minified code or data can be megabytes long and hold thousands of findings, so
// nothing here may cost (length of the line) or (number of findings) once per finding.

// fewFindings is up to how many findings on a line are compared with each other as strings.
// Beyond it their positions are compared, which is the same thing for all practical purposes
// and does not grow with the square of their number.
const fewFindings = 64

// columnCounter turns byte offsets into 1-based columns in characters, counting on from the
// previous offset when they come in order.
type columnCounter struct {
	text   string
	at     int
	column int
}

func (c *columnCounter) next(offset int) int {
	if offset < c.at || c.column == 0 {
		c.at, c.column = 0, 1
	}
	c.column += utf8.RuneCountInString(c.text[c.at:offset])
	c.at = offset
	return c.column
}

// span returns the part of the line a finding covers: from its start to the end of the
// value, or of the text the value was decoded from.
func (f *Finding) span() (start, end int) {
	if f.encoded != "" {
		return f.start, f.start + len(f.encoded)
	}
	return f.start, f.start + len(f.Secret)
}

type span struct{ start, end int }

// spanSet answers how a value relates to the findings on the same line.
type spanSet struct {
	values []string // few findings: compared as strings

	exact  map[string]bool // many: the values, and where they are
	spans  []span          // by start
	maxEnd []int           // the largest end among spans[:i+1]
}

func newSpanSet(fs []Finding) *spanSet {
	s := &spanSet{}
	for i := range fs {
		if fs[i].Secret != "" {
			start, end := fs[i].span()
			s.add(fs[i].Secret, start, end)
		}
	}
	return s.done()
}

func (s *spanSet) add(value string, start, end int) {
	s.values = append(s.values, value)
	if start >= 0 {
		s.spans = append(s.spans, span{start, end})
	}
}

// done must be called after the last add.
func (s *spanSet) done() *spanSet {
	if len(s.values) <= fewFindings {
		return s
	}
	s.exact = make(map[string]bool, len(s.values))
	for _, v := range s.values {
		s.exact[v] = true
	}
	sort.Slice(s.spans, func(i, j int) bool { return s.spans[i].start < s.spans[j].start })
	s.maxEnd = make([]int, len(s.spans))
	for i, sp := range s.spans {
		s.maxEnd[i] = sp.end
		if i > 0 {
			s.maxEnd[i] = max(sp.end, s.maxEnd[i-1])
		}
	}
	return s
}

// within reports whether v, at start, contains one of the values.
func (s *spanSet) within(v string, start int) bool {
	if s.exact == nil {
		for _, x := range s.values {
			if strings.Contains(v, x) {
				return true
			}
		}
		return false
	}
	if s.exact[v] {
		return true
	}
	if start < 0 {
		return false
	}
	// a span that starts inside v and ends inside it; spans nest at most a few deep, so the
	// first few that start inside decide
	i := sort.Search(len(s.spans), func(i int) bool { return s.spans[i].start >= start })
	for n := 0; i < len(s.spans) && s.spans[i].start < start+len(v) && n < fewFindings; i, n = i+1, n+1 {
		if s.spans[i].end <= start+len(v) {
			return true
		}
	}
	return false
}

// related reports whether v, at start, contains one of the values or is part of one.
func (s *spanSet) related(v string, start int) bool {
	if s.within(v, start) {
		return true
	}
	if s.exact == nil {
		for _, x := range s.values {
			if strings.Contains(x, v) {
				return true
			}
		}
		return false
	}
	if start < 0 {
		return false
	}
	i := sort.Search(len(s.spans), func(i int) bool { return s.spans[i].start > start })
	return i > 0 && s.maxEnd[i-1] >= start+len(v)
}

// touches reports whether one of the values covers any of the line from start to end. Only
// meaningful with many values.
func (s *spanSet) touches(start, end int) bool {
	i := sort.Search(len(s.spans), func(i int) bool { return s.spans[i].start >= end })
	return i > 0 && s.maxEnd[i-1] > start
}
