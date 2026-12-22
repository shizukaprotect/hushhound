package scan_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/config"
)

// allowing is a config whose allow.paths holds one glob.
func allowing(t *testing.T, glob string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(`{"allow": {"paths": ["`+glob+`"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func wantSkipped(t *testing.T, dir string) {
	t.Helper()
	_, errs := scanner(t, nil).ScanDir(dir, false)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "skipped") {
		t.Errorf("want one warning about skipped content, got %v", errs)
	}
}

func TestTooDeepArchiveIsReported(t *testing.T) {
	data, name := []byte(secretLine(70)), "a.py"
	for i := 0; i < 5; i++ {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		w, _ := z.Create(name)
		_, _ = w.Write(data)
		z.Close()
		data, name = b.Bytes(), "in.zip"
	}
	dir := t.TempDir()
	write(t, dir, "deep.zip", string(data))
	wantSkipped(t, dir)
}

// Skipping a huge entry of a compressed tar still decompresses it: 5 GiB of zeros here.
func TestDecompressionIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("decompresses gigabytes")
	}
	const size, block = 5 << 30, 1 << 28
	var head, member bytes.Buffer
	z := gzip.NewWriter(&head)
	if err := tar.NewWriter(z).WriteHeader(&tar.Header{Name: "big", Size: size, Mode: 0o644, Format: tar.FormatPAX}); err != nil {
		t.Fatal(err)
	}
	z.Close()
	z = gzip.NewWriter(&member)
	zeros := make([]byte, 1<<20)
	for i := 0; i < block>>20; i++ {
		_, _ = z.Write(zeros)
	}
	z.Close()
	for i := 0; i < size/block; i++ {
		head.Write(member.Bytes()) // gzip members can follow each other
	}
	dir := t.TempDir()
	write(t, dir, "bomb.tar.gz", head.String())
	wantSkipped(t, dir)
}
