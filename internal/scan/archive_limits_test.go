package scan_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func wantSkipped(t *testing.T, dir string) {
	t.Helper()
	_, errs := scanner(t, nil).ScanDir(dir, false)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "skipped") {
		t.Errorf("want one warning about skipped content, got %v", errs)
	}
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
