package scan_test

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/scan"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func bodyKey(seed int64) string {
	return pemKey("", td.Rand(seed, 64, td.Alnum), td.Rand(seed+100, 64, td.Alnum), td.Rand(seed+200, 64, td.Alnum))
}

// Replacing a private key in a file leaves its header line out of the diff.
func TestReplacedPrivateKey(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "conf.txt", "a\nb\nc\n"+bodyKey(1)+"d\n")
	commit(t, dir, "one")
	write(t, dir, "conf.txt", "a\nb\nc\n"+bodyKey(2)+"d\n")
	fs := scanStaged(t, dir)
	if len(fs) != 1 || fs[0].RuleID != "private-key" || fs[0].Line != 4 {
		t.Fatalf("staged: %+v", fs)
	}
	if whole := scanDir(t, dir); whole[0].Fingerprint != fs[0].Fingerprint {
		t.Error("staged and scan must give the key the same fingerprint")
	}
	commit(t, dir, "two")
	if fs := scanHistory(t, dir); len(fs) != 2 {
		t.Errorf("history: %d findings, want both keys", len(fs))
	}
	// changing the lines around a key does not add one
	write(t, dir, "conf.txt", "a\nb\nC\n"+bodyKey(2)+"D\n")
	if fs := scanStaged(t, dir); len(fs) != 0 {
		t.Errorf("neighbors changed: %v", rulesOf(fs))
	}
}

// Putting a key before another makes git show the new data under the old header, and then the
// old header again as new. Only the new key is new.
func TestKeyInsertedNextToAnother(t *testing.T) {
	for name, content := range map[string]string{
		"before": bodyKey(2) + bodyKey(1), "after": bodyKey(1) + bodyKey(2),
		"between": bodyKey(1) + bodyKey(2) + bodyKey(3),
	} {
		dir := newRepo(t)
		write(t, dir, "k.txt", strings.ReplaceAll(content, bodyKey(2), ""))
		commit(t, dir, "one")
		write(t, dir, "k.txt", content)
		fs := scanStaged(t, dir)
		var want string
		for _, f := range scanDir(t, dir) {
			if f.Line == 1+strings.Count(content[:strings.Index(content, bodyKey(2))], "\n") {
				want = f.Fingerprint
			}
		}
		if len(fs) != 1 || fs[0].Fingerprint != want {
			t.Errorf("%s: %d findings, or not the new key", name, len(fs))
		}
	}
}

func TestReplacedOpenSSHKey(t *testing.T) {
	first := base64.StdEncoding.EncodeToString([]byte("openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x003\x00"))
	key := func(seed int64) string {
		return pemKey("OPENSSH ", first, td.Rand(seed, 70, td.Alnum), td.Rand(seed+100, 70, td.Alnum))
	}
	dir := newRepo(t)
	write(t, dir, "k", key(1))
	commit(t, dir, "one")
	write(t, dir, "k", key(2))
	if fs := scanStaged(t, dir); len(fs) != 1 {
		t.Errorf("%v", rulesOf(fs))
	}
}

// A token split over two lines was found in files only, not in commits.
func TestSplitAcrossLinesInDiffs(t *testing.T) {
	k := awsID(77)
	dir := newRepo(t)
	write(t, dir, "a.py", "x = 1\nk = \""+k[:12]+"\" +\n    \"other\"\n")
	commit(t, dir, "one")
	write(t, dir, "a.py", "x = 1\nk = \""+k[:12]+"\" +\n    \""+k[12:]+"\"\n") // only the second line changes
	if fs := scanStaged(t, dir); len(fs) != 1 || fs[0].Line != 2 || fs[0].Encoding != "split" {
		t.Errorf("staged: %+v", fs)
	}
	commit(t, dir, "two")
	if fs := scanHistory(t, dir); len(fs) != 1 {
		t.Errorf("history: %v", rulesOf(fs))
	}
}

func TestLogEncodingDoesNotLoseTheCommit(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "a.py", secretLine(62))
	commit(t, dir, "one")
	git(t, dir, "config", "i18n.logOutputEncoding", "UTF-16")
	if fs := scanHistory(t, dir); len(fs) != 1 || fs[0].Commit != git(t, dir, "rev-parse", "HEAD") {
		t.Errorf("%+v", fs)
	}
}

func TestBareRepository(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "a.py", secretLine(63))
	commit(t, dir, "one")
	bare := filepath.Join(t.TempDir(), "bare.git")
	git(t, dir, "clone", "-q", "--bare", dir, bare)
	if err := scan.CheckRepo(bare); err != nil {
		t.Error(err)
	}
	if got := history(t, bare); got != "github-pat@a.py" {
		t.Errorf("got %q", got)
	}
	if err := scan.CheckRepo(t.TempDir()); err == nil {
		t.Error("a plain directory is not a repository")
	}
}

func TestShortBase64WithoutDigits(t *testing.T) {
	for seed := int64(0); ; seed++ {
		enc := base64.StdEncoding.EncodeToString([]byte(awsID(seed)))
		if strings.ContainsAny(enc, "0123456789") {
			continue
		}
		if fs := scanner(t, nil).ScanLine("s.yaml", 1, "data: "+enc); len(fs) != 1 {
			t.Errorf("%s: %v", enc, rulesOf(fs))
		}
		return
	}
}

func TestWhatWasLeftOutIsCounted(t *testing.T) {
	dir, sub := newRepo(t), newRepo(t)
	write(t, sub, "a", "a\n")
	commit(t, sub, "one")
	git(t, dir, "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub, "sub")
	write(t, dir, "docs/a.py", secretLine(65))
	write(t, dir, "gone.py", "x\n")
	commit(t, dir, "one")
	if err := os.Remove(filepath.Join(dir, "gone.py")); err != nil {
		t.Fatal(err)
	}
	s := scanner(t, allowing(t, "docs/"))
	fs, errs := s.ScanDir(dir, true)
	if len(fs) != 0 || len(errs) != 0 {
		t.Errorf("%v %v", rulesOf(fs), errs)
	}
	if s.Nested() != 1 || s.Excluded() != 1 {
		t.Errorf("nested %d, excluded %d, want 1 and 1", s.Nested(), s.Excluded())
	}
}
