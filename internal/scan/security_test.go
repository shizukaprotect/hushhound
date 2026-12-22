package scan_test

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceRefsCannotHideAFile(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "a.py", secretLine(61))
	commit(t, dir, "one")
	clean := filepath.Join(t.TempDir(), "clean")
	if err := os.WriteFile(clean, []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "replace", git(t, dir, "rev-parse", "HEAD:a.py"), git(t, dir, "-c", "core.autocrlf=false", "hash-object", "-w", clean))
	if got := history(t, dir); got != "github-pat@a.py" {
		t.Errorf("got %q", got)
	}
}

// An option such as --output=file changes where git writes, and hushhound would read nothing
// and report a clean history.
func TestHistoryRejectsOtherOptions(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "a.py", secretLine(64))
	commit(t, dir, "one")
	for _, revs := range [][]string{{"--output=x"}, {"--output", "x"}, {"--no-patch"}, {"-s"}, {"main", "--stat"}, {"-S", "x"}} {
		if _, err := scanner(t, nil).ScanHistory(dir, revs); err == nil {
			t.Errorf("%v: no error", revs)
		}
	}
	for _, revs := range [][]string{{"main"}, {"--all"}, {"--since=2001-01-01"}, {"--since", "2001-01-01"}, {"-1"}, {"-n", "1"}, {"main", "--", "a.py"}} {
		fs, err := scanner(t, nil).ScanHistory(dir, revs)
		if err != nil || len(fs) != 1 {
			t.Errorf("%v: %d findings, %v", revs, len(fs), err)
		}
	}
}

func TestPasswordsAreHiddenWhole(t *testing.T) {
	s := scanner(t, nil)
	pw := s.ScanLine("a.py", 1, urlLine("Summer2026"))
	key := s.ScanLine("a.py", 1, secretLine(66))
	if len(pw) != 1 || len(key) != 1 {
		t.Fatal(rulesOf(pw), rulesOf(key))
	}
	if got := pw[0].Redacted(); got != "******" {
		t.Errorf("password: %q", got)
	}
	if got := key[0].Redacted(); got != "ghp_****** (40 chars)" {
		t.Errorf("token: %q", got)
	}
}
