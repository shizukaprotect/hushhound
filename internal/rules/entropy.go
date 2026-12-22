package rules

import (
	"math"
	"regexp"
	"strings"
)

// Entropy returns the Shannon entropy of s in bits per character.
// Random base64 sits near 6, random hex near 4, English words around 3 to 3.5.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// placeholderWords mark values that are obviously not real secrets.
var placeholderWords = []string{
	"example", "sample", "dummy", "placeholder", "changeme", "change_me", "your_", "your-",
	"yourkey", "yoursecret", "insert", "replace", "redacted", "xxxx", "****", "....", "todo",
	"fixme", "test", "notreal", "not_real", "fake", "test1234", "password123", "secret123", "<", ">",
	"${", "{{", "%(", "process.env", "os.environ", "getenv", "env(", "env.", "vault:",
}

// commonFakes are values people write when they mean "a password goes here".
var commonFakes = map[string]bool{
	"password": true, "passwd": true, "pass": true, "secret": true, "pwd": true, "admin": true,
	"root": true, "user": true, "username": true, "123456": true, "12345678": true, "qwerty": true,
	"letmein": true, "hunter2": true, "foobar": true, "foo": true, "bar": true, "pa55word": true,
	"p@ssw0rd": true, "p@ssword": true, "postgres": true, "mysql": true, "guest": true,
}

// IsPlaceholder reports whether a candidate value looks like a template, variable or example.
func IsPlaceholder(v string) bool {
	l := strings.ToLower(v)
	if commonFakes[l] {
		return true
	}
	for _, w := range placeholderWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	// one character repeated, or a short run repeated ("abcabcabc")
	if len(v) > 0 && strings.Count(v, v[:1]) == len(v) {
		return true
	}
	for size := 2; size <= 12 && size*3 <= len(v); size++ {
		if strings.Repeat(v[:size], len(v)/size) == v[:len(v)/size*size] {
			return true
		}
	}
	return false
}

// charClasses counts how many of lower, upper, digit and other appear in s.
func charClasses(s string) int {
	var lo, up, di, ot bool
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lo = true
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= '0' && r <= '9':
			di = true
		default:
			ot = true
		}
	}
	n := 0
	for _, b := range []bool{lo, up, di, ot} {
		if b {
			n++
		}
	}
	return n
}

// LooksRandom is the entropy test for generic "secret = value" assignments.
// Hex strings get a lower threshold because their alphabet is only 16 characters.
func LooksRandom(v string) bool {
	if len(v) < 16 || IsPlaceholder(v) {
		return false
	}
	h := Entropy(v)
	if isHex(v) {
		return len(v) >= 32 && h >= 3.0
	}
	return h >= 3.5 && charClasses(v) >= 2
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// ClassChanges returns how often consecutive letters and digits switch class (lower, upper,
// digit), from 0 to 1; separators such as _ - . are skipped. Random tokens switch on about 60%
// of characters (base62) or 47% (hex); identifiers such as EncapsulationKeySize768 or
// campaign_2019_spring_q3 on 25% or less, because they are made of words.
func ClassChanges(s string) float64 {
	prev, n, steps := -1, 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		cl := -1
		switch {
		case c >= 'a' && c <= 'z':
			cl = 0
		case c >= 'A' && c <= 'Z':
			cl = 1
		case c >= '0' && c <= '9':
			cl = 2
		}
		if cl < 0 {
			continue
		}
		if prev >= 0 {
			steps++
			if cl != prev {
				n++
			}
		}
		prev = cl
	}
	if steps == 0 {
		return 0
	}
	return float64(n) / float64(steps)
}

var testPathish = regexp.MustCompile(`(^|/)(tests?|__tests__|specs?|testdata|test-data|testing|fixtures?|__fixtures__|__mocks__|mocks?|e2e)/|(_test\.go|\.(test|spec)\.[cm]?[jt]sx?|_test\.py|_spec\.rb|tests?\.(java|kt|cs))$|(^|/)test_[^/]+\.py$`)

// IsTestPathish reports whether a lowercase slash-separated path looks like test code or data.
func IsTestPathish(lowerPath string) bool { return testPathish.MatchString(lowerPath) }

// StrongPassword reports whether v looks like a chosen password rather than a word, a
// placeholder or an identifier: 8 to 64 characters drawn from at least three of lowercase,
// uppercase, digits and symbols, with no spaces.
func StrongPassword(v string) bool {
	if len(v) < 8 || len(v) > 64 || strings.ContainsAny(v, " \t") || IsPlaceholder(v) {
		return false
	}
	return charClasses(v) >= 3 && Entropy(v) >= 2.5
}
