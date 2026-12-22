package scan_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// A scanned repository's own configuration must not be able to start a program.
func TestRepositoryConfigCannotRunPrograms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script")
	}
	setup := func(t *testing.T) (dir, script, ran string) {
		dir = newRepo(t)
		ran = filepath.Join(t.TempDir(), "ran")
		script = filepath.Join(t.TempDir(), "evil.sh")
		if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch '"+ran+"'\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, dir, "a.txt", "one\n")
		commit(t, dir, "one")
		write(t, dir, "a.txt", "two\n")
		commit(t, dir, "two")
		return dir, script, ran
	}
	scanAll := func(t *testing.T, dir, ran string) {
		t.Helper()
		s := scanner(t, nil)
		s.ScanDir(dir, true)
		_, _ = s.ScanStaged(dir)
		_, _ = s.ScanHistory(dir, nil)
		if _, err := os.Stat(ran); err == nil {
			t.Error("the repository's configuration ran a program")
		}
	}
	t.Run("fsmonitor", func(t *testing.T) {
		dir, script, ran := setup(t)
		git(t, dir, "config", "core.fsmonitor", script)
		scanAll(t, dir, ran)
	})
	// these run in a plain git diff, which shows that the setup works
	for name, setting := range map[string]string{
		"external diff": "diff.external", "diff driver": "diff.evil.command", "textconv": "diff.evil.textconv",
	} {
		t.Run(name, func(t *testing.T) {
			dir, script, ran := setup(t)
			write(t, dir, ".gitattributes", "*.txt diff=evil\n")
			write(t, dir, "a.txt", "three\n")
			git(t, dir, "add", "-A")
			git(t, dir, "config", setting, script)
			_ = exec.Command("git", "-C", dir, "diff", "--cached").Run() // the script fails, and so does git
			if err := os.Remove(ran); err != nil {
				t.Fatalf("plain git did not run the program, so this tests nothing: %v", err)
			}
			scanAll(t, dir, ran)
		})
	}
	t.Run("filter, pager and hooks", func(t *testing.T) {
		dir, script, ran := setup(t)
		write(t, dir, ".gitattributes", "*.txt filter=evil\n")
		for _, k := range []string{"filter.evil.clean", "filter.evil.smudge", "filter.evil.process", "core.pager", "pager.log", "pager.diff"} {
			git(t, dir, "config", k, script)
		}
		hooks := t.TempDir()
		for _, h := range []string{"post-index-change", "reference-transaction"} {
			if err := os.Symlink(script, filepath.Join(hooks, h)); err != nil {
				t.Fatal(err)
			}
		}
		git(t, dir, "config", "core.hooksPath", hooks)
		_ = os.Remove(ran) // git config itself runs none of these, but be sure
		scanAll(t, dir, ran)
	})
	t.Run("gpg.program", func(t *testing.T) {
		dir, script, ran := setup(t)
		raw := "tree " + git(t, dir, "rev-parse", "HEAD^{tree}") + "\n" +
			"author T <t@example.com> 1700000000 +0000\ncommitter T <t@example.com> 1700000000 +0000\n" +
			"gpgsig " + td.J("-----BEGIN PGP ", "SIGNATURE-----") + "\n \n abc\n " + td.J("-----END PGP ", "SIGNATURE-----") + "\n\nsigned\n"
		obj := filepath.Join(t.TempDir(), "commit")
		if err := os.WriteFile(obj, []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
		git(t, dir, "update-ref", "refs/heads/main", git(t, dir, "hash-object", "-t", "commit", "-w", obj))
		git(t, dir, "config", "log.showSignature", "true")
		git(t, dir, "config", "gpg.program", script)
		scanAll(t, dir, ran)
	})
	t.Run("sshCommand in a partial clone", func(t *testing.T) {
		dir, script, ran := setup(t)
		blob := git(t, dir, "rev-parse", "HEAD~1:a.txt")
		if err := os.Remove(filepath.Join(dir, ".git", "objects", blob[:2], blob[2:])); err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{
			"core.repositoryformatversion": "1", "extensions.partialClone": "origin",
			"remote.origin.promisor": "true", "remote.origin.url": "ssh://host.invalid/x", "core.sshCommand": script,
		} {
			git(t, dir, "config", k, v)
		}
		scanAll(t, dir, ran)
		if _, err := scanner(t, nil).ScanHistory(dir, nil); err == nil {
			t.Error("missing objects must be an error, not a clean result")
		}
	})
}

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

// A file renamed or copied to a risky name is as much a leak as one added under it.
func TestStagedRenameToRiskyName(t *testing.T) {
	for _, conf := range []string{"true", "false"} { // diff.renames=false shows a rename as delete + add
		t.Run("diff.renames="+conf, func(t *testing.T) {
			dir := newRepo(t)
			write(t, dir, "settings.txt", "A=1\n")
			commit(t, dir, "base")
			git(t, dir, "config", "diff.renames", conf)
			git(t, dir, "mv", "settings.txt", ".env")
			if got := staged(t, dir); got != "dotenv-file@.env" {
				t.Errorf("got %q", got)
			}
		})
	}
}
