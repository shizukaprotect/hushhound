package scan

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode"
	"unicode/utf16"
)

// diffText turns the added lines of one file in a diff into text, or finds that the file is
// binary. git --text cuts lines at every 0x0A byte, also in UTF-16, where the line end is two
// bytes: in little-endian text its NUL lands at the start of the next line, in big-endian text
// at the end of this one.
type diffText struct {
	order  binary.ByteOrder // set once the file is known to be UTF-16
	bom    binary.ByteOrder // what a byte order mark says, until a NUL byte bears it out
	peeked int              // bytes checked so far; ScanReader looks at binaryPeek too
	nul    bool             // saw NULs that do not say yet whether this is UTF-16 or binary
}

// next returns the text of an added line, or binary = true if the file is not text.
func (d *diffText) next(line string) (text string, isBinary bool) {
	if d.order == nil && d.peeked < binaryPeek {
		head := line[:min(len(line), binaryPeek-d.peeked)]
		first := d.peeked == 0
		d.peeked += len(line) + 1
		switch {
		case first && strings.HasPrefix(line, "\xff\xfe"):
			d.bom = binary.LittleEndian
		case first && strings.HasPrefix(line, "\xfe\xff"):
			d.bom = binary.BigEndian
		}
		switch {
		case strings.IndexByte(head, 0) < 0:
			// no NUL byte yet: ordinary text, whatever mark it starts with
		case d.bom != nil:
			d.order = d.bom
		default:
			if len(line) < 16 {
				d.nul = true // too short to judge, and too short to hold a secret
				return "", false
			}
			for _, o := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
				if looksLikeText(decodeUTF16Line(line, o)) {
					d.order = o
				}
			}
			if d.order == nil {
				return "", true
			}
		}
	}
	if d.order == nil {
		return line, false
	}
	return decodeUTF16Line(line, d.order), false
}

// undecided reports a file with NUL bytes that never turned out to be UTF-16.
func (d *diffText) undecided() bool { return d.nul && d.order == nil }

// decodeUTF16Line decodes one line of --text output, without its 0x0A byte.
func decodeUTF16Line(line string, order binary.ByteOrder) string {
	b := []byte(line)
	if len(b)%2 == 1 { // half of a line end
		if order == binary.LittleEndian {
			b = bytes.TrimPrefix(b, []byte{0})
		} else {
			b = bytes.TrimSuffix(b, []byte{0})
		}
	}
	units := make([]uint16, 0, len(b)/2)
	for ; len(b) >= 2; b = b[2:] {
		units = append(units, order.Uint16(b))
	}
	if len(units) > 0 && units[0] == 0xFEFF {
		units = units[1:]
	}
	return strings.TrimRight(string(utf16.Decode(units)), "\r\n")
}

// looksLikeText accepts a line of printable characters, at least half of them from the
// alphabets of Europe: random bytes decode to rare CJK characters and unassigned ones.
func looksLikeText(s string) bool {
	common, all := 0, 0
	for _, r := range s {
		if r == unicode.ReplacementChar || r != '\t' && !unicode.IsPrint(r) {
			return false
		}
		if r < 0x500 {
			common++
		}
		all++
	}
	return all > 0 && common*2 >= all
}
