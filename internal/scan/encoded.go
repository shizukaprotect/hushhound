package scan

import (
	"encoding/base64"
	"slices"
	"strings"
	"unicode/utf8"
)

// Secrets are often hidden in plain sight: base64-encoded in Kubernetes secrets and CI
// variables, or split into "ghp_abc" + "def..." to get past a scanner. Both are undone here
// and the result goes through the same rules. Findings keep the rule's fingerprint, so a
// baseline that accepts the plain secret accepts the encoded one too.

const (
	minBase64 = 20 // 15 bytes decoded: shorter values hold no token format
	maxBase64 = 4096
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
	var runs []string
	var specific []Finding
	specificDone := false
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
		if !specificDone {
			specific, specificDone = specificOnly(found), true
		}
		if insideFound(run, specific) {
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
			f.Column = utf8.RuneCountInString(line[:start]) + 1
			out = append(out, f)
			runs = append(runs, run)
		}
	}
	if len(runs) == 0 {
		return found
	}
	kept := found[:0:0]
	for _, f := range found {
		generic := f.RuleID == "generic-secret"
		if generic && slices.ContainsFunc(runs, func(r string) bool { return strings.Contains(f.Secret, r) }) {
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

// mixedCase skips runs that are words, paths or hex: base64 of text mixes cases and digits.
func mixedCase(s string) bool {
	var up, low, dig bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		up = up || c >= 'A' && c <= 'Z'
		low = low || c >= 'a' && c <= 'z'
		dig = dig || c >= '0' && c <= '9'
	}
	return up && low && dig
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

func insideFound(v string, found []Finding) bool {
	for _, f := range found {
		if f.Secret != "" && (strings.Contains(f.Secret, v) || strings.Contains(v, f.Secret)) {
			return true
		}
	}
	return false
}

// joinLiterals removes the joins between adjacent string literals: "abc" + "def",
// 'abc'+'def', "abc" . "def". It reports false when there are none. A byte loop rather than a
// regular expression: it runs on every line with a quote and a plus sign.
func joinLiterals(text string) (string, bool) {
	var b []byte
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
		i = j
	}
	if b == nil {
		return text, false
	}
	return string(append(b, text[last:]...)), true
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
	joined, ok := joinLiterals(text)
	if !ok {
		return nil
	}
	fs, _ := s.ruleFindings(file, lineNo, joined, inTest)
	var out []Finding
	for _, f := range dedupeOverlaps(fs) {
		if strings.Contains(line, f.Secret) || strings.Contains(next, f.Secret) || insideFound(f.Secret, found) {
			continue
		}
		f.Description += " (split into several strings)"
		f.Encoding = "split"
		if k := strings.Index(line, f.Secret[:min(len(f.Secret), 6)]); k >= 0 {
			f.Column = utf8.RuneCountInString(line[:k]) + 1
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
