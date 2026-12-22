package report

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clean makes text from a scanned repository safe to print on a terminal: control characters
// and invisible formatting characters are spelled out. File names and author names may hold
// escape sequences that hide or rewrite lines, a finding for example.
//
// "##[" starts a command in GitHub's older syntax, anywhere on a line, and is broken up.
func Clean(s string) string {
	s = strings.ReplaceAll(s, "##[", `#\x23[`)
	plain := true
	for _, r := range s {
		if r == utf8.RuneError || invisible(r) {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1, r < 0x80 && unicode.IsControl(r):
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case invisible(r):
			if r > 0xFFFF {
				fmt.Fprintf(&b, "\\U%08x", r)
			} else {
				fmt.Fprintf(&b, "\\u%04x", r)
			}
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// invisible reports control and formatting characters, line and paragraph separators, and the
// letters that are drawn as nothing.
func invisible(r rune) bool {
	switch r {
	case 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0:
		return true
	}
	return unicode.In(r, unicode.C, unicode.Zl, unicode.Zp)
}
