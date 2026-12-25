package scan

import (
	"encoding/base64"
	"sort"
	"strings"
	"unicode/utf8"
)

// Secrets are often hidden in plain sight: base64-encoded in Kubernetes secrets and CI
// variables, or split into "ghp_abc" + "def..." to get past a scanner. Both are undone here
// and the result goes through the same rules. Findings keep the rule's fingerprint, so a
// baseline that accepts the plain secret accepts the encoded one too.

const (
	minBase64 = 20    // 15 bytes decoded: shorter values hold no token format
	maxBase64 = 16384 // a PEM file with an 8192-bit RSA key encodes to about 8,600
)

func base64Byte(c byte) bool { return base64Set[c] }

var base64Set = func() (t [256]bool) {
	for c := 0; c < 256; c++ {
		t[c] = c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_'
	}
	return
}()

// encodedFindings decodes the base64 runs on a line and scans what they decode to. A generic
// finding on the encoded run itself gives way to the decoded, specific one.
func (s *Scanner) encodedFindings(file string, lineNo int, line string, inTest bool, found []Finding) []Finding {
	var out []Finding
	var specific *spanSet
	runSpans := &spanSet{}
	cols := columnCounter{text: line}
	for i := 0; i < len(line); {
		if !base64Byte(line[i]) {
			i++
			continue
		}
		j := i
		for j < len(line) && base64Byte(line[j]) {
			j++
		}
		run := line[i:j]
		for j < len(line) && line[j] == '=' && j-i < len(run)+2 {
			j++
		}
		start := i
		i = j
		if len(run) < minBase64 || len(run) > maxBase64 || !mixedCase(run) {
			continue
		}
		if specific == nil {
			specific = newSpanSet(specificOnly(found))
		}
		if specific.related(run, start) {
			continue
		}
		text, ok := decodeBase64(run)
		if !ok {
			continue
		}
		fs, _ := s.ruleFindings(file, lineNo, text, inTest)
		for _, f := range dedupeOverlaps(fs) {
			if f.RuleID == "generic-secret" && !strings.ContainsAny(text, "=:") {
				continue // decoded noise that happens to look random
			}
			f.Description += " (base64-encoded)"
			f.Encoding, f.encoded = "base64", run
			f.Column, f.start = cols.next(start), start
			out = append(out, f)
			runSpans.add(run, start, start+len(run))
		}
	}
	if len(out) == 0 {
		return found
	}
	runSpans.done()
	kept := found[:0:0]
	for _, f := range found {
		if f.RuleID == "generic-secret" && runSpans.within(f.Secret, f.start) {
			continue
		}
		kept = append(kept, f)
	}
	return append(kept, out...)
}

func specificOnly(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.RuleID != "generic-secret" {
			out = append(out, f)
		}
	}
	return out
}

// mixedCase skips runs that are words, paths or hex: base64 of text mixes cases. About
// one in ten short tokens encodes to a run without digits, so none are asked for.
func mixedCase(s string) bool {
	var up, low bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		up = up || c >= 'A' && c <= 'Z'
		low = low || c >= 'a' && c <= 'z'
	}
	return up && low
}

// decodeBase64 accepts standard and URL-safe base64, padded or not, and only text: binary
// blobs (images, compressed data) are not scanned.
func decodeBase64(run string) (string, bool) {
	run = strings.TrimRight(run, "=")
	enc := base64.RawStdEncoding
	if strings.ContainsAny(run, "-_") {
		if strings.ContainsAny(run, "+/") {
			return "", false
		}
		enc = base64.RawURLEncoding
	}
	// check a prefix first: most long runs in code are images or hashes
	if n := len(run); n > 64 {
		head, err := enc.DecodeString(run[:64])
		if err != nil || !printable(head) {
			return "", false
		}
	}
	b, err := enc.DecodeString(run)
	if err != nil || !printable(b) {
		return "", false
	}
	return string(b), true
}

func printable(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

// cut is a join removed by joinLiterals: joined text from offset at on was removed bytes
// further along before.
type cut struct{ at, removed int }

// joinLiterals removes the joins between adjacent string literals: "abc" + "def",
// 'abc'+'def', "abc" . "def". It returns no cuts when there are none. A byte loop rather than a
// regular expression: it runs on every line with a quote and a plus sign.
func joinLiterals(text string) (string, []cut) {
	var b []byte
	var cuts []cut
	last := 0
	for i := 0; i < len(text); i++ {
		q := text[i]
		if q != '"' && q != '\'' {
			continue
		}
		j := i + 1
		for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
			j++
		}
		if j >= len(text) || (text[j] != '+' && text[j] != '.') {
			continue
		}
		j++
		for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
			j++
		}
		if j >= len(text) || text[j] != q {
			continue
		}
		b = append(b, text[last:i]...)
		last = j + 1
		cuts = append(cuts, cut{len(b), last - len(b)})
		i = j
	}
	if cuts == nil {
		return text, nil
	}
	return string(append(b, text[last:]...)), cuts
}

// before returns the offset in the original text of an offset in the joined one, and whether
// a join was cut out between it and the n bytes that follow.
func before(cuts []cut, offset, n int) (original int, split bool) {
	i := sort.Search(len(cuts), func(i int) bool { return cuts[i].at > offset })
	original = offset
	if i > 0 {
		original += cuts[i-1].removed
	}
	return original, i < len(cuts) && cuts[i].at < offset+n
}

// joinedFindings scans line (and next, the following line, if not empty) with adjacent
// string literals joined, and reports secrets that only appear joined.
func (s *Scanner) joinedFindings(file string, lineNo int, line, next string, inTest bool, found []Finding) []Finding {
	text := line
	if next != "" {
		text = strings.TrimRight(line, " \t") + strings.TrimLeft(next, " \t")
	} else if !strings.ContainsAny(line, "+.") || strings.Count(line, `"`)+strings.Count(line, "'") < 4 {
		return nil
	}
	joined, cuts := joinLiterals(text)
	if cuts == nil {
		return nil
	}
	fs, _ := s.ruleFindings(file, lineNo, joined, inTest)
	fs = dedupeOverlaps(fs)
	known := newSpanSet(found)
	cols := columnCounter{text: line}
	var out []Finding
	for _, f := range fs {
		start, split := before(cuts, f.start, len(f.Secret))
		if !split {
			continue // there without joining anything
		}
		if len(fs) <= fewFindings && (strings.Contains(line, f.Secret) || strings.Contains(next, f.Secret)) {
			continue
		}
		if known.related(f.Secret, -1) {
			continue
		}
		f.Description += " (split into several strings)"
		f.Encoding = "split"
		if f.start = -1; start < len(line) {
			f.Column, f.start = cols.next(start), start
		}
		out = append(out, f)
	}
	return out
}

// continued reports a line ending in a string literal followed by + or . (concatenation).
func continued(line string) bool {
	t := strings.TrimRight(line, " \t")
	if len(t) < 2 {
		return false
	}
	last := t[len(t)-1]
	if last != '+' && last != '.' {
		return false
	}
	t = strings.TrimRight(t[:len(t)-1], " \t")
	return strings.HasSuffix(t, `"`) || strings.HasSuffix(t, "'")
}

func startsQuoted(line string) bool {
	t := strings.TrimLeft(line, " \t")
	return strings.HasPrefix(t, `"`) || strings.HasPrefix(t, "'")
}
