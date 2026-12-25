package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func zipOf(t *testing.T, names ...string) string {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i, n := range names {
		f, err := w.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(tokenLine(int64(130 + i))))
	}
	w.Close()
	return b.String()
}

func tarOf(t *testing.T, content string) string {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: "a.py", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(content))
	w.Close()
	return b.String()
}

func gzipOf(content string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(content))
	w.Close()
	return b.String()
}

// history and staged read text only. A clean result must say which files that left out.
func TestArchivesInDiffsAreSaid(t *testing.T) {
	const note = "note: 1 archive(s) or compressed file(s) were not opened"
	for name, c := range map[string]struct {
		file, content string
		want          bool
	}{
		"zip":                 {"a.dat", zipOf(t, "a.py"), true},
		"tar":                 {"a.dat", tarOf(t, tokenLine(131)), true},
		"gzip":                {"a.dat", gzipOf(tokenLine(132)), true},
		"xz":                  {"a.dat", "\xfd7zXZ\x00\x00\x01\x02", true},
		"text":                {"a.txt", "nothing\n", false},
		"text with ustar":     {"a.txt", strings.Repeat("#", 257) + "ustar\n", false},
		"other binary":        {"a.bin", "\x7fELF\x00\x00\x01" + strings.Repeat("\x00", 40), false},
		"text called archive": {"a.zip", "a pointer to a file kept elsewhere\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := gitRepo(t)
			put(t, c.content, dir, c.file)
			gitIn(t, dir, "add", "-A")
			if code, _, errs := runCLI("staged", dir); code != exitClean || strings.Contains(errs, note) != c.want {
				t.Errorf("staged: exit %d, stderr %q", code, errs)
			}
			commitAll(t, dir)
			put(t, c.content+"\n", dir, c.file) // a second version is still one file
			commitAll(t, dir)
			if code, _, errs := runCLI("history", dir); code != exitClean || strings.Contains(errs, note) != c.want {
				t.Errorf("history: exit %d, stderr %q", code, errs)
			}
		})
	}
}

// The diff of a changed archive may start past its first bytes; then the name has to do.
func TestChangedArchiveIsSaid(t *testing.T) {
	dir := gitRepo(t)
	old := tarOf(t, strings.Repeat("line\n", 50))
	put(t, old, dir, "a.tar")
	put(t, strings.Repeat("line\n", 50), dir, "a.txt")
	commitAll(t, dir)
	put(t, strings.Replace(old, strings.Repeat("line\n", 50), strings.Repeat("line\n", 48)+"nile\nline\n", 1), dir, "a.tar")
	put(t, strings.Repeat("line\n", 49)+"nile\n", dir, "a.txt")
	gitIn(t, dir, "add", "-A")
	if _, _, errs := runCLI("staged", dir); !strings.Contains(errs, "note: 1 archive(s)") {
		t.Errorf("stderr %q", errs)
	}
}

func TestSkippedArchiveInDiffIsNotCounted(t *testing.T) {
	dir := gitRepo(t)
	put(t, zipOf(t, "a.py"), dir, "vendor", "a.zip")
	put(t, `{"allow": {"paths": ["vendor/"]}}`, dir, ".hushhound.json")
	commitAll(t, dir)
	if _, _, errs := runCLI("history", dir); strings.Contains(errs, "archive(s)") || !strings.Contains(errs, "allow.paths") {
		t.Errorf("stderr %q", errs)
	}
}

// Self-extracting programs and executable jars start as a program or a script.
func TestZipAtTheEndOfAFileIsSaid(t *testing.T) {
	archive := zipOf(t, "a.py")
	const note = "a zip archive at its end was not opened"
	for name, c := range map[string]struct {
		content string
		want    bool
	}{
		"program":                  {"\x7fELF\x00\x00" + strings.Repeat("\x00", 600) + archive, true},
		"script":                   {"#!/bin/sh\nexec java -jar \"$0\"\n" + archive, true},
		"long script":              {"#!/bin/sh\n" + strings.Repeat("# a comment\n", 2000) + archive, true},
		"zip":                      {archive, false},
		"end record in text":       {"PK is how a zip starts, PK\x05\x06 how it ends\n", false},
		"program without a zip":    {"\x7fELF\x00\x00" + strings.Repeat("\x00", 600), false},
		"empty zip after a script": {"#!/bin/sh\n" + zipOf(t), false},
	} {
		dir := t.TempDir()
		put(t, c.content, dir, "run")
		if _, _, errs := runCLI("scan", "--no-git", dir); strings.Contains(errs, "note: run: "+note) != c.want {
			t.Errorf("%s: stderr %q", name, errs)
		}
		if _, _, errs := runCLI("scan", "--no-git", "--no-archives", dir); strings.Contains(errs, note) {
			t.Errorf("%s with --no-archives: stderr %q", name, errs)
		}
	}
	dir := t.TempDir() // the rest of the file is still scanned
	put(t, "#!/bin/sh\n"+strings.Repeat("# a comment\n", 1000)+"K="+td.ChecksumToken("ghp_", 133)+"\n"+archive, dir, "run")
	found(t, "scan", "--no-git", dir)
	if _, _, errs := runCLI("scan", "--no-git", filepath.Join(dir, "run")); !strings.Contains(errs, note) {
		t.Errorf("one file: stderr %q", errs)
	}
	if err := os.Remove(filepath.Join(dir, "run")); err != nil { // Windows cannot while it is open
		t.Error(err)
	}
}
