package scan

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
)

// Archives are opened in memory with fixed budgets, so a zip bomb or a deeply nested archive
// costs at most a bounded amount of time and memory.
const (
	// MaxArchiveSize is the largest archive file opened (docker save output can be large).
	MaxArchiveSize = 512 << 20
	// maxArchiveTotal caps the bytes read out of one top-level archive, nested ones included.
	maxArchiveTotal = 1 << 30
	maxArchiveDepth = 3 // image.tar → layer.tar.gz → app.jar
	maxEntries      = 100_000
)

type archiveKind int

const (
	notArchive archiveKind = iota
	zipArchive
	gzipStream
	tarArchive
)

// sniff tells an archive by its first bytes, not its name: docker image layers have none.
func sniff(head []byte) archiveKind {
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")):
		return zipArchive
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return gzipStream
	case len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")):
		return tarArchive
	}
	return notArchive
}

type archiveBudget struct{ left int64 }

func (b *archiveBudget) take(n int64) bool {
	b.left -= n
	return b.left >= 0
}

var errBudget = errors.New("archive too large or too deeply nested; the rest was skipped")

// scanArchiveFile scans the entries of the archive at path. display names it in findings;
// entries are shown as archive.zip!dir/file.
func (s *Scanner) scanArchiveFile(path, display string, kind archiveKind) ([]Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	budget := &archiveBudget{left: maxArchiveTotal}
	return s.scanArchive(f, info.Size(), display, kind, 1, budget)
}

func (s *Scanner) scanArchive(r io.ReaderAt, size int64, display string, kind archiveKind, depth int, budget *archiveBudget) ([]Finding, error) {
	if depth > maxArchiveDepth {
		return nil, nil
	}
	var out []Finding
	var firstErr error
	visit := func(name string, rd io.Reader, n int64) {
		inner := display + "!" + name
		if s.Config.AllowedPath(inner) || s.Config.AllowedPath(name) {
			return
		}
		out = append(out, s.ScanPath(inner)...)
		limit := s.MaxFileSize
		if n > limit {
			limit = MaxArchiveSize // might be a nested archive
		}
		if n > limit || !budget.take(n) {
			if budget.left < 0 && firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", display, errBudget)
			}
			return
		}
		data, err := io.ReadAll(io.LimitReader(rd, limit+1))
		if err != nil || int64(len(data)) > limit {
			return
		}
		if k := sniff(data[:min(len(data), 512)]); k != notArchive {
			more, err := s.scanArchive(bytes.NewReader(data), int64(len(data)), inner, k, depth+1, budget)
			out = append(out, more...)
			if err != nil && firstErr == nil {
				firstErr = err
			}
			return
		}
		if int64(len(data)) > s.MaxFileSize {
			return
		}
		more, _ := s.ScanReader(inner, bytes.NewReader(data))
		out = append(out, more...)
	}
	switch kind {
	case zipArchive:
		zr, err := zip.NewReader(r, size)
		if err != nil {
			return nil, nil // not a valid zip after all
		}
		for i, zf := range zr.File {
			if i >= maxEntries {
				break
			}
			if zf.FileInfo().IsDir() {
				continue
			}
			rc, err := zf.Open()
			if err != nil {
				continue
			}
			visit(zf.Name, rc, int64(zf.UncompressedSize64))
			rc.Close()
		}
	case gzipStream:
		gz, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
		if err != nil {
			return nil, nil
		}
		br := bufio.NewReader(gz)
		head, _ := br.Peek(512)
		if sniff(head) == tarArchive {
			walkTar(br, visit)
		} else {
			// a single compressed file: config.json.gz
			visit(trimGz(path.Base(display)), br, s.MaxFileSize)
		}
	case tarArchive:
		walkTar(io.NewSectionReader(r, 0, size), visit)
	}
	return out, firstErr
}

func walkTar(r io.Reader, visit func(string, io.Reader, int64)) {
	tr := tar.NewReader(r)
	for i := 0; i < maxEntries; i++ {
		h, err := tr.Next()
		if err != nil {
			return
		}
		if h.Typeflag == tar.TypeReg {
			visit(h.Name, tr, h.Size)
		}
	}
}

func trimGz(name string) string {
	if ext := path.Ext(name); ext == ".gz" || ext == ".tgz" {
		return name[:len(name)-len(ext)]
	}
	return name
}
