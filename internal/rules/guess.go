package rules

import (
	"encoding/base64"
	"math"
	"strings"
	"unicode/utf8"
)

// minGeneratedBits is how much randomness a token format needs before a hash of the token is
// safe to publish. 2^80 guesses are out of reach; the 2^32 of eight hex digits are not.
const minGeneratedBits = 80

// randomBits is the least randomness a value built from parts can have.
func randomBits(parts []Part) float64 {
	bits := 0.0
	for _, p := range parts {
		if p.lit == "" {
			bits += float64(p.min) * math.Log2(float64(len(p.alphabet)))
		}
	}
	return bits
}

// guessableWords are pieces of passwords people choose, after undoing the usual substitutions
// (P@ssw0rd becomes password).
var guessableWords = []string{
	"pass", "pwd", "secret", "admin", "root", "user", "login", "welcome", "qwer", "asdf", "abcd",
	"1234", "love", "test", "demo", "local", "server", "database", "mysql", "postgres", "redis",
	"spring", "summer", "autumn", "winter", "company", "master", "super", "dragon", "monkey",
	"hello", "token", "access", "prod", "develop", "staging", "change", "temp", "default",
}

var unleet = strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a", "$", "s", "!", "i")

// Unguessable reports whether a value found next to a secret-looking name was almost
// certainly generated, so that a hash of it cannot be reversed by trying likely passwords. It
// errs towards false: a generated value it doubts is merely treated like a password.
func Unguessable(v string) bool {
	if len(v) < 24 || !LooksRandom(v) {
		return false
	}
	// base64 of text hides whatever the text is, often user:password
	if raw := decodeAnyBase64(v); raw != nil && mostlyText(raw) {
		return false
	}
	if isHex(v) {
		// 32 and 40 digits may be the MD5, NTLM or SHA-1 of a password, which a guess list
		// reverses as easily as the password itself
		return len(v) != 32 && len(v) != 40
	}
	if Entropy(v) < 4 || ClassChanges(v) < 0.4 {
		return false
	}
	lower := strings.ToLower(v)
	plain := unleet.Replace(lower)
	for _, w := range guessableWords {
		if strings.Contains(lower, w) || strings.Contains(plain, w) {
			return false
		}
	}
	for y := 0; y+4 <= len(v); y++ { // a year
		if (v[y:y+2] == "19" || v[y:y+2] == "20") && isDigit(v[y+2]) && isDigit(v[y+3]) {
			return false
		}
	}
	return true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func decodeAnyBase64(v string) []byte {
	v = strings.TrimRight(v, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(v); err == nil {
			return raw
		}
	}
	return nil
}

func mostlyText(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	n := 0
	for _, c := range b {
		if c >= 0x20 && c != 0x7f {
			n++
		}
	}
	return n*10 >= len(b)*9
}
