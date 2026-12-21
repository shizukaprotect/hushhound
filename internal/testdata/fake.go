// Package testdata builds fake secrets at run time for tests. No secret-shaped string is
// written in the source, so this repository passes its own scan and GitHub push protection.
package testdata

import (
	"math/rand"
	"strings"

	"github.com/shizukaprotect/hushhound/internal/rules"
)

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// Rand returns n characters from alphabet, deterministic for a given seed.
func Rand(seed int64, n int, alphabet string) string {
	r := rand.New(rand.NewSource(seed))
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(alphabet[r.Intn(len(alphabet))])
	}
	return b.String()
}

// J joins parts, so a prefix and its body never sit together in the source.
func J(parts ...string) string { return strings.Join(parts, "") }

// ChecksumToken builds a token with a valid GitHub/npm-style CRC32 checksum.
func ChecksumToken(prefix string, seed int64) string {
	body := Rand(seed, 30, alnum)
	return J(prefix, body, rules.Base62CRC32(body))
}

// Alnum is the alphabet for token bodies.
const Alnum = alnum
