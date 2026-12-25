package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

// These tests come from a security audit of 0.17.0. They go through the command line, since
// that is what has to be right: a secret is reported, or the output says what was left out.

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=T", "-c", "user.email=t@example.com",
		"-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func put(t *testing.T, content string, path ...string) {
	t.Helper()
	p := filepath.Join(path...)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, to string, path ...string) {
	t.Helper()
	if err := os.Symlink(to, filepath.Join(path...)); err != nil {
		t.Skip("no symbolic links here: ", err)
	}
}

func gitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q", "-b", "main")
	return dir
}

func commitAll(t *testing.T, dir string) {
	t.Helper()
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "x")
}

func tokenLine(seed int64) string { return "k = \"" + td.ChecksumToken("ghp_", seed) + "\"\n" }

// found fails the test unless the command reports the token.
func found(t *testing.T, args ...string) {
	t.Helper()
	if code, out, errs := runCLI(args...); code != exitFindings || !strings.Contains(out, "github-pat") {
		t.Errorf("%s: exit %d\n%s%s", args[0], code, out, errs)
	}
}

func TestRepositoryConfigMustBeAFile(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	put(t, `{"private_field": 1}`, outside, "other.json")
	link(t, filepath.Join(outside, "other.json"), dir, ".hushhound.json")
	code, _, errs := runCLI("scan", "--no-git", dir)
	if code != exitError || strings.Contains(errs, "private_field") || !strings.Contains(errs, "not a regular file") {
		t.Errorf("exit %d: %s", code, errs)
	}
	big := t.TempDir()
	put(t, strings.Repeat(" ", 2<<20)+"{}", big, ".hushhound.json")
	if code, _, errs := runCLI("scan", "--no-git", big); code != exitError {
		t.Errorf("a 2 MiB config: exit %d: %s", code, errs)
	}
}

func TestEndlessBaseline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/zero")
	}
	dir := t.TempDir()
	link(t, "/dev/zero", dir, "b.json")
	if code, _, errs := runCLI("scan", "--no-git", "--baseline", filepath.Join(dir, "b.json"), dir); code != exitError {
		t.Errorf("exit %d: %s", code, errs)
	}
}

// What has to be scanned must not get lost to a stricter check either.
func TestDamagedAndUnusualFilesAreStillScanned(t *testing.T) {
	line := tokenLine(16)
	packed := func(name string, data []byte) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		f, _ := w.Create(name)
		_, _ = f.Write(data)
		w.Close()
		return b.Bytes()
	}
	outer := packed("in.jar", packed("a.py", []byte(line)))
	at := bytes.LastIndex(outer, []byte("PK\x01\x02"))
	outer[at+16] ^= 1 // the checksum of in.jar
	utf16 := []byte{0xff, 0xfe}
	for i := 0; i < 8000; i++ {
		utf16 = append(utf16, 0x2d, 0x4e)
	}
	for _, c := range []byte("\n" + line) {
		utf16 = append(utf16, c, 0)
	}
	for name, data := range map[string][]byte{"o.zip": outer, "zh.txt": utf16, "7z.txt": []byte("7z\xbc\xaf\x27\x1c\n" + line)} {
		dir := t.TempDir()
		put(t, string(data), dir, name)
		found(t, "scan", "--no-git", dir)
		found(t, "scan", "--no-git", filepath.Join(dir, name))
	}
}

func TestLinkNamedOnTheCommandLineIsFollowed(t *testing.T) {
	base := t.TempDir()
	put(t, tokenLine(1), base, "real", "a.py")
	link(t, "real", base, "dirlink")
	link(t, filepath.Join("real", "a.py"), base, "filelink.py")
	found(t, "scan", "--no-git", filepath.Join(base, "dirlink"))
	found(t, "scan", "--no-git", filepath.Join(base, "filelink.py"))
}

func TestScanStaysInTheDirectory(t *testing.T) {
	outside, dir := t.TempDir(), gitRepo(t)
	put(t, tokenLine(2), outside, "creds.txt")
	put(t, "x\n", dir, "d", "creds.txt")
	commitAll(t, dir)
	if err := os.RemoveAll(filepath.Join(dir, "d")); err != nil {
		t.Fatal(err)
	}
	link(t, outside, dir, "d")
	code, out, errs := runCLI("scan", dir)
	if code != exitClean || strings.Contains(out, "github-pat") || !strings.Contains(errs, "lead out of the scanned directory") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

func TestUnreadableRepositoryIsSaid(t *testing.T) {
	dir := gitRepo(t)
	put(t, tokenLine(3), dir, "node_modules", "x", "a.py")
	commitAll(t, dir)
	found(t, "scan", dir)
	gitIn(t, dir, "config", "core.bare", "true")
	if _, _, errs := runCLI("scan", dir); !strings.Contains(errs, "git could not list the files") {
		t.Errorf("core.bare: %q", errs)
	}
	gitIn(t, dir, "config", "core.bare", "false")
	put(t, "not an index", dir, ".git", "index")
	if _, _, errs := runCLI("scan", dir); !strings.Contains(errs, "git could not list the files") {
		t.Errorf("tracked files were left out without a word: %q", errs)
	}
}

func TestLocallyHiddenFilesAreSaid(t *testing.T) {
	dir := gitRepo(t)
	put(t, tokenLine(4), dir, "a.py")
	put(t, "*\n", dir, ".git", "info", "exclude")
	if _, _, errs := runCLI("scan", dir); !strings.Contains(errs, "info/exclude") {
		t.Errorf("info/exclude: %q", errs)
	}
	put(t, "# only comments\n", dir, ".git", "info", "exclude")
	if _, _, errs := runCLI("scan", dir); errs != "" {
		t.Errorf("nothing is hidden: %q", errs)
	}
}

// Files in .git can claim that a commit has no parents, which hides everything before it.
func TestForgedAncestryDoesNotHideCommits(t *testing.T) {
	setup := func(t *testing.T) string {
		dir := gitRepo(t)
		for _, c := range []string{"a\n", tokenLine(5), "b\n"} {
			put(t, c, dir, "a.py")
			commitAll(t, dir)
		}
		found(t, "history", dir)
		return dir
	}
	t.Run("grafts", func(t *testing.T) {
		dir := setup(t)
		put(t, gitIn(t, dir, "rev-parse", "HEAD")+"\n", dir, ".git", "info", "grafts")
		found(t, "history", dir)
	})
	t.Run("commit-graph", func(t *testing.T) {
		dir := setup(t)
		gitIn(t, dir, "commit-graph", "write", "--reachable")
		path := filepath.Join(dir, ".git", "objects", "info", "commit-graph")
		g, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		at := bytes.Index(g, []byte("CDAT"))
		if at < 0 {
			t.Skip("unknown commit-graph layout")
		}
		start := binary.BigEndian.Uint64(g[at+4:])
		for i := 0; i < 3; i++ { // tree (20 bytes), first parent, second parent, date
			binary.BigEndian.PutUint32(g[int(start)+i*36+20:], 0x70000000)
		}
		sum := sha1.Sum(g[:len(g)-20])
		copy(g[len(g)-20:], sum[:])
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, g, 0o644); err != nil {
			t.Fatal(err)
		}
		if n := gitIn(t, dir, "rev-list", "--count", "HEAD"); n != "1" {
			t.Skipf("this git does not believe the forged graph (%s commits)", n)
		}
		found(t, "history", dir)
	})
}

func TestHistoryReadsEveryStash(t *testing.T) {
	dir := gitRepo(t)
	put(t, "a\n", dir, "a.py")
	commitAll(t, dir)
	put(t, tokenLine(6), dir, "a.py")
	gitIn(t, dir, "stash", "-q")
	put(t, "later\n", dir, "a.py")
	gitIn(t, dir, "stash", "-q")
	found(t, "history", dir)
}

func TestStagedLinkTurnedIntoAFile(t *testing.T) {
	for _, name := range []string{"cfg.py", ".env"} {
		dir := gitRepo(t)
		put(t, "x\n", dir, "x")
		link(t, "x", dir, name)
		commitAll(t, dir)
		if gitIn(t, dir, "ls-files", "-s", name)[:6] != "120000" {
			t.Skip("git does not store links here")
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		put(t, tokenLine(7), dir, name)
		gitIn(t, dir, "add", "-A")
		found(t, "staged", dir)
	}
}

// scan looks for NUL bytes at the start of a file; a diff starts anywhere in it.
func TestLateNULByteDoesNotHideAKey(t *testing.T) {
	dir := gitRepo(t)
	text := strings.Repeat("some line of text\n", 1000)
	put(t, text, dir, "a.py")
	commitAll(t, dir)
	// the first line changes too, so the diff also has a part at the top of the file
	put(t, "changed\n"+text+tokenLine(8)+"padding padding \x00 padding\n", dir, "a.py")
	gitIn(t, dir, "add", "-A")
	found(t, "scan", dir)
	found(t, "staged", dir)
	commitAll(t, dir)
	found(t, "history", dir)
}

func TestFalseByteOrderMark(t *testing.T) {
	for _, bom := range []string{"\xff\xfe", "\xfe\xff"} {
		dir := gitRepo(t)
		put(t, bom+"\n"+tokenLine(9), dir, "a.py")
		gitIn(t, dir, "add", "-A")
		found(t, "scan", dir)
		found(t, "staged", dir)
	}
}

// Whatever cannot be read as an archive is either scanned some other way or mentioned.
func TestArchivesAreNeverSkippedSilently(t *testing.T) {
	line := tokenLine(10)
	zipped := func(method uint16, flags uint16) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		f, err := w.CreateRaw(&zip.FileHeader{Name: "a.py", Method: method, Flags: flags, CRC32: crc32.ChecksumIEEE([]byte(line)),
			CompressedSize64: uint64(len(line)), UncompressedSize64: uint64(len(line))})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(line))
		w.Close()
		return b.Bytes()
	}
	smaller := zipped(zip.Store, 0) // the directory says the entry has 3 bytes
	dir := bytes.Index(smaller, []byte("PK\x01\x02"))
	binary.LittleEndian.PutUint32(smaller[dir+24:], 3)
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write(bytes.Repeat([]byte("line of a log\n"), 500_000))
	_, _ = gw.Write([]byte(line))
	gw.Close()
	tarred := func(kind byte) []byte {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		if err := w.WriteHeader(&tar.Header{Name: "a.py", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(line))}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(line))
		w.Close()
		raw := b.Bytes()
		raw[156] = kind
		copy(raw[148:156], "        ")
		sum := 0
		for _, c := range raw[:512] {
			sum += int(c)
		}
		copy(raw[148:156], fmt.Sprintf("%06o\x00 ", sum))
		return raw
	}
	ustar := []byte(strings.Repeat("#", 256) + "\nustar\n" + line)
	whole := zipped(zip.Store, 0)
	folder := bytes.ReplaceAll(whole, []byte("a.py"), []byte("a.p/"))
	for name, data := range map[string][]byte{
		"text before a zip":      append([]byte("PK\x03\x04 some text\n"+line), whole...),
		"text after a tar":       append(tarred('0'), line...),
		"folder with data":       folder,
		"7-Zip magic, then text": []byte("7z\xbc\xaf\x27\x1c\n" + line),
		"zip magic, then text":   []byte("PK\x03\x04\n" + line),
		"gzip magic, then text":  []byte("\x1f\x8b\n" + line),
		"ustar in text":          ustar,
		"bzip2 in zip":           zipped(12, 0),
		"encrypted zip":          zipped(zip.Store, 1),
		"cut zip":                zipped(zip.Store, 0)[:60],
		"zip that lies":          smaller,
		"long gzip":              gz.Bytes(),
		"contiguous tar entry":   tarred('7'),
		"cut tar":                tarred('0')[:530],
		"xz":                     append([]byte("\xfd7zXZ\x00"), 0, 1, 2, 3),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			put(t, string(data), dir, "f.dat")
			if code, _, errs := runCLI("scan", "--no-git", dir); code == exitClean && errs == "" {
				t.Error("no finding and not a word")
			}
		})
	}
}

func TestAllowedPathsInArchivesAreCounted(t *testing.T) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, _ := w.Create("docs/x.py")
	_, _ = f.Write([]byte(tokenLine(11)))
	w.Close()
	dir := t.TempDir()
	put(t, b.String(), dir, "a.zip")
	put(t, `{"allow": {"paths": ["docs/"]}}`, dir, ".hushhound.json")
	if _, _, errs := runCLI("scan", "--no-git", dir); !strings.Contains(errs, "allow.paths") {
		t.Errorf("stderr %q", errs)
	}
}

// A few kilobytes of zip can list the same data a thousand times.
func TestOverlappingZipEntriesAreScannedOnce(t *testing.T) {
	var one bytes.Buffer
	w := zip.NewWriter(&one)
	f, _ := w.Create("a.py")
	_, _ = f.Write([]byte(tokenLine(12) + strings.Repeat("password token secret api_key = AKIA ghp_ sk_live_\n", 20_000)))
	w.Close()
	raw := one.Bytes()
	at := bytes.Index(raw, []byte("PK\x01\x02"))
	end := bytes.LastIndex(raw, []byte("PK\x05\x06"))
	entry := raw[at:end]
	const n = 1000
	out := append(append([]byte{}, raw[:at]...), bytes.Repeat(entry, n)...)
	tail := append([]byte{}, raw[end:]...)
	binary.LittleEndian.PutUint16(tail[8:], n)
	binary.LittleEndian.PutUint16(tail[10:], n)
	binary.LittleEndian.PutUint32(tail[12:], uint32(n*len(entry)))
	dir := t.TempDir()
	put(t, string(append(out, tail...)), dir, "a.zip")
	start := time.Now()
	code, report, errs := runCLI("scan", "--no-git", dir)
	if code != exitFindings || !strings.Contains(report, "github-pat") || !strings.Contains(errs, "overlap") {
		t.Errorf("exit %d\n%s", code, errs)
	}
	if took := time.Since(start); took > 60*time.Second {
		t.Errorf("took %v", took)
	}
}

// Every header on a line used to keep its own copy of the lines after it.
func TestManyKeyHeadersBeforeALongLine(t *testing.T) {
	header := "-----BEGIN " + "PRIVATE KEY-----" + strings.Repeat(" ", 1030)
	dir := t.TempDir()
	put(t, strings.Repeat(header, 1500)+"\n"+strings.Repeat(". ", 1_000_000)+"\n", dir, "a.txt")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if code, _, errs := runCLI("scan", "--no-git", dir); code != exitFindings {
		t.Fatalf("exit %d: %s", code, errs)
	}
	runtime.ReadMemStats(&after)
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 1500 {
		t.Errorf("allocated %d MiB for a 3.6 MB file", used)
	}
}

func TestLongHistoryLineIsSaidToBeCut(t *testing.T) {
	dir := gitRepo(t)
	put(t, strings.Repeat("x ", 3<<20)+tokenLine(13), dir, "a.js")
	commitAll(t, dir)
	if _, _, errs := runCLI("history", dir); !strings.Contains(errs, "larger than") {
		t.Errorf("stderr %q", errs)
	}
}

// The log of a GitHub Actions job obeys lines that start with "::".
func TestConfigErrorsCannotGiveCommands(t *testing.T) {
	dir := t.TempDir()
	put(t, `{"rules": [{"id": "a", "regex": "(\n::error file=main.go::forged\n::stop-commands::x"}]}`, dir, ".hushhound.json")
	_, _, errs := runCLI("scan", "--no-git", dir)
	for _, l := range strings.Split(errs, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "::") {
			t.Errorf("a command reached the log: %q", l)
		}
	}
	if got := cleanLines("fatal: x\n  ::error::y"); strings.Contains(got, "\n  ::") || strings.Contains(got, "\n::") {
		t.Errorf("git's messages: %q", got)
	}
}

// Nobody but the owner of the machine decides where hooks go or what runs in them.
func TestInstallHookStaysInTheRepository(t *testing.T) {
	t.Run("core.hooksPath", func(t *testing.T) {
		dir, outside := gitRepo(t), t.TempDir()
		gitIn(t, dir, "config", "core.hooksPath", filepath.Join(outside, "bin"))
		if code, _, _ := runCLI("install-hook", dir); code != exitError {
			t.Errorf("exit %d", code)
		}
		if _, err := os.Stat(filepath.Join(outside, "bin")); err == nil {
			t.Error("wrote outside the repository")
		}
	})
	t.Run("core.worktree", func(t *testing.T) {
		dir, outside := gitRepo(t), t.TempDir()
		gitIn(t, dir, "config", "core.worktree", outside)
		gitIn(t, dir, "config", "core.hooksPath", filepath.Join(outside, "bin"))
		if code, _, _ := runCLI("install-hook", dir); code != exitError {
			t.Errorf("exit %d", code)
		}
		if _, err := os.Stat(filepath.Join(outside, "bin")); err == nil {
			t.Error("wrote outside the repository")
		}
	})
	t.Run("the user's own setting, in an included file", func(t *testing.T) {
		dir, outside, home := gitRepo(t), t.TempDir(), t.TempDir()
		hooks := filepath.ToSlash(filepath.Join(outside, "bin"))
		put(t, "[core]\n\thooksPath = "+hooks+"\n", home, "more")
		put(t, "[include]\n\tpath = more\n", home, "config")
		t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, "config"))
		if code, _, errs := runCLI("install-hook", dir); code != exitClean {
			t.Errorf("exit %d: %s", code, errs)
		}
	})
	t.Run("linked hooks folder", func(t *testing.T) {
		dir, outside := gitRepo(t), t.TempDir()
		if err := os.RemoveAll(filepath.Join(dir, ".git", "hooks")); err != nil {
			t.Fatal(err)
		}
		link(t, outside, dir, ".git", "hooks")
		if code, _, _ := runCLI("install-hook", dir); code != exitError {
			t.Errorf("exit %d", code)
		}
		if _, err := os.Stat(filepath.Join(outside, "pre-commit")); err == nil {
			t.Error("wrote outside the repository")
		}
	})
	t.Run("a folder of its own", func(t *testing.T) { // as husky does
		dir := gitRepo(t)
		gitIn(t, dir, "config", "core.hooksPath", ".githooks")
		if code, _, errs := runCLI("install-hook", dir); code != exitClean {
			t.Errorf("exit %d: %s", code, errs)
		}
	})
	t.Run("a second work tree", func(t *testing.T) {
		dir, tree := gitRepo(t), filepath.Join(t.TempDir(), "tree")
		put(t, "x\n", dir, "x")
		commitAll(t, dir)
		gitIn(t, dir, "worktree", "add", "-q", tree)
		if code, _, errs := runCLI("install-hook", tree); code != exitClean {
			t.Errorf("exit %d: %s", code, errs)
		}
	})
}

func TestNamesMadeOfSecretsAreRedacted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("path lengths")
	}
	tok := td.ChecksumToken("ghp_", 14)
	dir := t.TempDir()
	put(t, "k = \""+tok+"\"\n", dir, tok, "a.py")
	put(t, tokenLine(17), dir, tok, "b.py")
	for _, format := range []string{"text", "json", "sarif", "github", "markdown", "csv"} {
		code, out, _ := runCLI("scan", "--no-git", "--format", format, dir)
		if code != exitFindings || strings.Contains(out, tok) {
			t.Errorf("%s: exit %d, token shown: %v", format, code, strings.Contains(out, tok))
		}
	}
}

// A name may hold a secret that was found in another file, or in one that is left out of the report.
func TestSecretsInNamesOfOtherFilesAreRedacted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("path lengths")
	}
	tok := td.J("glc", "bt-", td.Rand(1200, 20, td.Alnum))
	longer := tok + td.Rand(1201, 8, td.Alnum) // must not leave its end behind when tok is replaced
	dir := gitRepo(t)
	put(t, "k = \""+tok+"\"\nl = \""+longer+"\"\n", dir, "tests", "a.py") // low in a test file
	put(t, tokenLine(18), dir, "backup-"+tok, "b.py")
	put(t, tokenLine(19), dir, "backup-"+longer, "c.py")
	commitAll(t, dir)
	for _, cmd := range [][]string{{"scan"}, {"history"}, {"scan", "--min-severity", "high"}, {"history", "--min-severity", "high"}} {
		for _, format := range []string{"text", "json", "sarif", "github", "markdown", "csv"} {
			args := append(append([]string{}, cmd...), "--format", format, dir)
			code, out, _ := runCLI(args...)
			if code != exitFindings || strings.Contains(out, tok) || strings.Contains(out, longer[len(tok):]) {
				t.Errorf("%v %s: exit %d, or a token is shown", cmd, format, code)
			}
		}
	}
	_, out, _ := runCLI("scan", "--no-redact", "--format", "json", dir)
	if !strings.Contains(out, "backup-"+tok) {
		t.Error("--no-redact must keep names as they are")
	}
}

func TestReportOverALinkToADevice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/null")
	}
	dir := t.TempDir()
	put(t, tokenLine(15), dir, "a.py")
	link(t, "/dev/null", dir, "r.json")
	report := filepath.Join(dir, "r.json")
	if code, _, errs := runCLI("scan", "--no-git", "--format", "json", "--output", report, dir); code != exitFindings {
		t.Fatalf("exit %d: %s", code, errs)
	}
	data, err := os.ReadFile(report)
	if err != nil || !json.Valid(data) {
		t.Errorf("the report was lost: %q %v", data, err)
	}
}
