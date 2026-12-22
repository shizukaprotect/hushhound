package scan_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/scan"

	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func newRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	return dir
}

func commit(t *testing.T, dir, msg string) {
	t.Helper()
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", msg)
}

func history(t *testing.T, dir string) string {
	t.Helper()
	fs, err := scanner(t, nil).ScanHistory(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(rulesOf(fs), " ")
}

func staged(t *testing.T, dir string) string {
	t.Helper()
	fs, err := scanner(t, nil).ScanStaged(dir)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(rulesOf(fs), " ")
}

func secretLine(seed int64) string { return "k = \"" + td.ChecksumToken("ghp_", seed) + "\"\n" }

func TestHistoryScansMergeCommits(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "a", "a\n")
	commit(t, dir, "base")
	git(t, dir, "checkout", "-q", "-b", "side")
	write(t, dir, "side.py", secretLine(1))
	commit(t, dir, "side")
	side := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "checkout", "-q", "main")
	write(t, dir, "b", "b\n")
	commit(t, dir, "main")
	git(t, dir, "merge", "-q", "--no-commit", "side")
	write(t, dir, "merge.py", secretLine(2))
	commit(t, dir, "merge")

	fs, err := scanner(t, nil).ScanHistory(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rulesOf(fs), " "); got != "github-pat@merge.py github-pat@side.py" {
		t.Fatalf("got %q", got)
	}
	if fs[1].Commit != side {
		t.Error("a branch's secret must be reported at its own commit, not at the merge")
	}
}

func TestHistoryScansStash(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "a.py", "a\n")
	commit(t, dir, "base")
	write(t, dir, "a.py", secretLine(3))
	git(t, dir, "stash", "-q")
	if got := history(t, dir); got != "github-pat@a.py" {
		t.Errorf("got %q", got)
	}
}

func TestDiffFileNamesAndBinaryFiles(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, ".gitattributes", "*.py -diff\n")
	write(t, dir, "hidden.py", secretLine(4))
	write(t, dir, "my app/.env", "A=1\n")
	write(t, dir, "release.p12", "\x00\x01\n\x00\n")
	write(t, dir, "image.bin", secretLine(5)+"\x00\n"+secretLine(6)) // binary: content is skipped, as in scan
	want := "github-pat@hidden.py dotenv-file@my app/.env private-key-file@release.p12"
	git(t, dir, "add", "-A")
	if got := staged(t, dir); got != want {
		t.Errorf("staged: got %q", got)
	}
	commit(t, dir, "all")
	if got := history(t, dir); got != want {
		t.Errorf("history: got %q", got)
	}
}

func TestGitConfigCannotHideChanges(t *testing.T) {
	for _, kv := range []string{"log.showRoot=false", "diff.relative=true", "diff.noprefix=true", "diff.mnemonicPrefix=true", "core.bigFileThreshold=1", "log.diffMerges=off"} {
		t.Run(kv, func(t *testing.T) {
			dir := newRepo(t)
			write(t, dir, "b/a.py", secretLine(7))
			write(t, dir, "sub/x", "x\n")
			commit(t, dir, "root")
			k, v, _ := strings.Cut(kv, "=")
			git(t, dir, "config", k, v)
			if got := history(t, filepath.Join(dir, "sub")); got != "github-pat@b/a.py" {
				t.Errorf("got %q", got)
			}
		})
	}
}

func TestIsShallow(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "a", "1\n")
	commit(t, dir, "1")
	write(t, dir, "a", "2\n")
	commit(t, dir, "2")
	if scan.IsShallow(dir) {
		t.Error("a full repository is not shallow")
	}
	clone := filepath.Join(t.TempDir(), "clone")
	git(t, dir, "clone", "-q", "--depth", "1", "file:///"+strings.TrimPrefix(filepath.ToSlash(dir), "/"), clone)
	if !scan.IsShallow(clone) {
		t.Error("a --depth 1 clone is shallow")
	}
}
