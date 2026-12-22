package scan_test

import (
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/shizukaprotect/hushhound/internal/config"
	"github.com/shizukaprotect/hushhound/internal/scan"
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

// The same files must be found in a commit and in history. git cuts lines at the 0x0A byte,
// in the middle of a UTF-16 line end.
func TestUTF16InDiffs(t *testing.T) {
	for _, c := range []struct {
		name           string
		bigEndian, bom bool
		eol            string
	}{
		{"LE with BOM, CRLF (PowerShell)", false, true, "\r\n"},
		{"LE with BOM, LF", false, true, "\n"},
		{"LE without BOM", false, false, "\r\n"},
		{"BE with BOM", true, true, "\r\n"},
		{"BE without BOM", true, false, "\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			enc := func(s string) string {
				return encodeUTF16(strings.ReplaceAll(s, "\n", c.eol), c.bigEndian, c.bom)
			}
			dir := newRepo(t)
			write(t, dir, "a.ps1", enc("# şifre ayarları\n\n"+secretLine(21)+"x\n"))
			git(t, dir, "add", "-A")
			check := func(what string, fs []scan.Finding, line int) {
				t.Helper()
				if len(fs) != 1 || fs[0].RuleID != "github-pat" || fs[0].Line != line {
					t.Errorf("%s: %+v", what, fs)
				}
			}
			check("staged, new file", scanStaged(t, dir), 3)
			commit(t, dir, "one")
			check("history", scanHistory(t, dir), 3)
			// a change in the middle of the file: no byte order mark in the diff
			write(t, dir, "a.ps1", enc("# şifre ayarları\n\n"+secretLine(21)+"\n"+secretLine(22)+"x\n"))
			check("staged, changed file", scanStaged(t, dir), 5)
			// no line end at the end of the file
			write(t, dir, "a.ps1", enc("# şifre ayarları\n\n"+secretLine(21)+strings.TrimSuffix(secretLine(23), "\n")))
			check("staged, last line", scanStaged(t, dir), 4)
		})
	}
}

func TestBinaryFilesInDiffsAreStillSkipped(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "a.bin", secretLine(24)+"\x00\x01\x02\x03"+strings.Repeat("\x07\x91", 20)+"\n"+secretLine(25))
	write(t, dir, "b.bin", secretLine(26)+"\x00\n") // the only NUL is on a short line
	if fs := scanStaged(t, dir); len(fs) != 0 {
		t.Errorf("staged: %v", rulesOf(fs))
	}
	commit(t, dir, "x")
	if fs := scanHistory(t, dir); len(fs) != 0 {
		t.Errorf("history: %v", rulesOf(fs))
	}
}

func scanStaged(t *testing.T, dir string) []scan.Finding {
	t.Helper()
	git(t, dir, "add", "-A")
	fs, err := scanner(t, nil).ScanStaged(dir)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func scanHistory(t *testing.T, dir string) []scan.Finding {
	t.Helper()
	fs, err := scanner(t, nil).ScanHistory(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}
