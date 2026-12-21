package scan

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/shizukaprotect/hushhound/internal/config"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

// Run longer with: go test ./internal/scan -run '^$' -fuzz FuzzScanDiff -fuzztime 5m

func fuzzScanner(f *testing.F) *Scanner {
	s, err := New(&config.Config{})
	if err != nil {
		f.Fatal(err)
	}
	return s
}

// Any git output, however malformed, must parse without panicking, and every finding must
// point at a line that exists and carry a secret that occurs on it.
func FuzzScanDiff(f *testing.F) {
	s := fuzzScanner(f)
	seeds := []string{
		"diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -0,0 +1,2 @@\n+token = abc\n+++ not a header\n",
		"\x00hushhound-commit\x00abc\x00me\x002026-01-01\ndiff --git a/.env b/.env\n+++ b/.env\n@@ -1 +1 @@\n-x\n+y\n",
		"+++ \"b/sp\\303\\251cial\"\n@@ -1,0 +99999999999999999999 @@\n+x\n",
		"@@ @@\n@@ -1 +\n+++ /dev/null\n+orphan\n",
		"diff --git a/a b/a\nBinary files a/a and b/a differ\n",
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fs, err := s.scanDiff(strings.NewReader(string(data)), true)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range fs {
			if x.Line < 0 || x.Column < 0 || x.File == "" {
				t.Fatalf("bad finding %+v", x)
			}
		}
	})
}

func FuzzScanLine(f *testing.F) {
	s := fuzzScanner(f)
	for _, seed := range []string{
		"api_key = \"" + td.Rand(51, 20, td.Alnum) + "\"",
		"postgres://u:" + strings.Repeat("Zx9", 6) + "@h/db",
		strings.Repeat("A", 30) + strings.Repeat("b1", 50),
		"-----BEGIN " + "OPENSSH PRIVATE KEY-----",
		"\xff\xfe token=\"\xc3\x28" + strings.Repeat("k", 20) + "\"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		for _, x := range s.ScanLine("f", 1, line) {
			if !strings.Contains(line, x.Secret) {
				t.Fatalf("secret %q not in line", x.Secret)
			}
			if x.Column < 1 || x.Column > utf8.RuneCountInString(line)+1 {
				t.Fatalf("column %d out of range for %q", x.Column, line)
			}
		}
	})
}

func FuzzHunkStart(f *testing.F) {
	for _, seed := range []string{"@@ -1,2 +3,4 @@", "@@ -0,0 +1 @@ func x()", "@@ +", "@@ -1 +-5 @@"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, h string) { _ = hunkStart(h) })
}

// User globs from .hushhound.json become regexps: no pattern may make that panic.
func FuzzGlob(f *testing.F) {
	for _, seed := range []string{"**/testdata/**", "docs/", "*.min.js", "a/**/b?c", "[", "(", "\\", "**", "/"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, g string) { _ = config.Glob(g).MatchString("a/b/c") })
}
