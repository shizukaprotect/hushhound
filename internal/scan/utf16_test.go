package scan_test

import (
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/shizukaprotect/hushhound/internal/config"
)

func encodeUTF16(s string, bigEndian, bom bool) string {
	units := utf16.Encode([]rune(s))
	if bom {
		units = append([]uint16{0xFEFF}, units...)
	}
	var b strings.Builder
	for _, u := range units {
		if bigEndian {
			b.WriteByte(byte(u >> 8))
			b.WriteByte(byte(u))
		} else {
			b.WriteByte(byte(u))
			b.WriteByte(byte(u >> 8))
		}
	}
	return b.String()
}

// Windows tools (PowerShell's Out-File, regedit, many .NET apps) write UTF-16. Its NUL bytes made
// these files look binary, so they were skipped without a word.
func TestUTF16FilesAreScanned(t *testing.T) {
	dir := t.TempDir()
	text := "# exported settings\n" + secretLine(11)
	write(t, dir, "le-bom.ps1", encodeUTF16(text, false, true))
	write(t, dir, "be-bom.reg", encodeUTF16(text, true, true))
	write(t, dir, "le-plain.txt", encodeUTF16(text, false, false))
	write(t, dir, "binary.dat", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"+secretLine(12))
	fs, errs := scanner(t, nil).ScanDir(dir, false)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	got := strings.Join(rulesOf(fs), " ")
	if got != "github-pat@be-bom.reg github-pat@le-bom.ps1 github-pat@le-plain.txt" {
		t.Fatalf("got %q", got)
	}
	for _, f := range fs {
		if f.Line != 2 {
			t.Errorf("%s: line %d, want 2", f.File, f.Line)
		}
	}
}

func TestTooLargeFilesAreCounted(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "small.py", secretLine(13))
	write(t, dir, "big.py", secretLine(14)+strings.Repeat("x = 1\n", 400))
	s := scanner(t, &config.Config{MaxFileSize: 1024})
	fs, _ := s.ScanDir(dir, false)
	if got := strings.Join(rulesOf(fs), " "); got != "github-pat@small.py" {
		t.Fatalf("got %q", got)
	}
	if s.TooLarge() != 1 {
		t.Fatalf("TooLarge = %d, want 1", s.TooLarge())
	}
}
