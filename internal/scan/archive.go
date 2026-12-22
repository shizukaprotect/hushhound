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

// Archives are read with fixed budgets, so a zip bomb or a deeply nested archive costs at most
// a bounded amount of time and memory. Entries are streamed: only an entry small enough to
// scan (MaxFileSize) or a nested zip, which needs random access, is held at once, and a nested
// zip larger than zipInMemory goes to a temporary file instead.
const (
	// MaxArchiveSize is the largest archive file opened (docker save output can be large).
	MaxArchiveSize = 512 << 20
	// maxArchiveTotal caps the bytes read out of one top-level archive, nested ones included.
	maxArchiveTotal = 1 << 30
	maxArchiveDepth = 3 // image.tar → layer.tar.gz → app.jar
	maxEntries      = 100_000
	// maxUnpacked caps the bytes decompressed from one top-level archive. Skipping an entry of a
	// compressed tar still means decompressing it, which maxArchiveTotal does not count.
	maxUnpacked = 4 << 30
	zipInMemory = 32 << 20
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

// archiveWalk collects what one top-level archive yields.
type archiveWalk struct {
	s        *Scanner
	budget   archiveBudget
	unpacked archiveBudget
	out      []Finding
	firstErr error
}

// unpack reads decompressed data until the archive's share is used up.
type unpack struct {
	w       *archiveWalk
	r       io.Reader
	display string
}

func (u *unpack) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	if !u.w.unpacked.take(int64(n)) {
		err = fmt.Errorf("%s: %w", u.display, errBudget)
		u.w.fail(err)
		return 0, err
	}
	return n, err
}

func (w *archiveWalk) fail(err error) {
	if err != nil && w.firstErr == nil {
		w.firstErr = err
	}
}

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
	w := &archiveWalk{s: s, budget: archiveBudget{left: maxArchiveTotal}, unpacked: archiveBudget{left: maxUnpacked}}
	if kind == zipArchive {
		w.zip(f, info.Size(), display, 1)
	} else {
		w.stream(f, display, kind, 1)
	}
	return w.out, w.firstErr
}

// zip walks a zip archive, which needs random access.
func (w *archiveWalk) zip(r io.ReaderAt, size int64, display string, depth int) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return // not a valid zip after all
	}
	for i, zf := range zr.File {
		if i >= maxEntries {
			w.fail(fmt.Errorf("%s: %w", display, errBudget))
			break
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		w.entry(display, zf.Name, rc, int64(zf.UncompressedSize64), depth)
		rc.Close()
	}
}

// stream walks a gzip or tar stream without holding it.
func (w *archiveWalk) stream(r io.Reader, display string, kind archiveKind, depth int) {
	switch kind {
	case gzipStream:
		gz, err := gzip.NewReader(r)
		if err != nil {
			return
		}
		defer gz.Close()
		br := bufio.NewReader(&unpack{w, gz, display})
		head, _ := br.Peek(512)
		if sniff(head) == tarArchive {
			w.tar(br, display, depth)
		} else {
			// a single compressed file, config.json.gz, whose size the header does not give
			w.entry(display, trimGz(path.Base(display)), br, -1, depth)
		}
	case tarArchive:
		w.tar(r, display, depth)
	}
}

// entry scans one file inside an archive; n is its size, or -1 if unknown.
func (w *archiveWalk) entry(display, name string, rd io.Reader, n int64, depth int) {
	s := w.s
	inner := display + "!" + name
	if s.excluded(inner) || s.Config.AllowedPath(name) {
		return
	}
	w.out = append(w.out, s.ScanPath(inner)...)
	if n > MaxArchiveSize {
		s.tooLarge.Add(1)
		return
	}
	if n >= 0 && !w.budget.take(n) {
		w.fail(fmt.Errorf("%s: %w", display, errBudget))
		return
	}
	// read only what the budget and the size limits allow, whatever the header says
	limit := int64(MaxArchiveSize)
	if n >= 0 {
		limit = n
	}
	br := bufio.NewReaderSize(io.LimitReader(rd, limit), 4096)
	head, _ := br.Peek(512)
	kind := sniff(head)
	switch {
	case kind == notArchive:
		if n > s.MaxFileSize {
			s.tooLarge.Add(1)
			return
		}
		more, _ := s.ScanReader(inner, io.LimitReader(br, s.MaxFileSize))
		w.out = append(w.out, more...)
	case depth >= maxArchiveDepth:
		w.fail(fmt.Errorf("%s: %w", inner, errBudget))
	case kind == zipArchive:
		w.nestedZip(br, inner, depth+1)
	default:
		w.stream(br, inner, kind, depth+1)
	}
}

// nestedZip copies a zip found inside another archive to where it can be read at random:
// memory if it is small, a temporary file otherwise.
func (w *archiveWalk) nestedZip(r io.Reader, display string, depth int) {
	data, err := io.ReadAll(io.LimitReader(r, zipInMemory+1))
	if err != nil {
		return
	}
	if len(data) <= zipInMemory {
		w.zip(bytes.NewReader(data), int64(len(data)), display, depth)
		return
	}
	tmp, err := os.CreateTemp("", "hushhound-*.zip")
	if err != nil {
		w.fail(err)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	_, err = io.Copy(tmp, io.MultiReader(bytes.NewReader(data), r))
	data = nil
	if err != nil {
		w.fail(err)
		return
	}
	info, err := tmp.Stat()
	if err != nil {
		w.fail(err)
		return
	}
	w.zip(tmp, info.Size(), display, depth)
}

func (w *archiveWalk) tar(r io.Reader, display string, depth int) {
	tr := tar.NewReader(r)
	for i := 0; ; i++ {
		h, err := tr.Next()
		if err != nil {
			return
		}
		if i >= maxEntries {
			w.fail(fmt.Errorf("%s: %w", display, errBudget))
			return
		}
		if h.Typeflag == tar.TypeReg {
			w.entry(display, h.Name, tr, h.Size, depth)
		}
	}
}

func trimGz(name string) string {
	if ext := path.Ext(name); ext == ".gz" || ext == ".tgz" {
		return name[:len(name)-len(ext)]
	}
	return name
}
