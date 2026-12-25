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
	"regexp"
	"sort"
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
	// maxExpansion times its own size, but at least minArchiveTotal, is what is scanned of an
	// archive. Source code compresses to a tenth or so.
	maxExpansion    = 200
	minArchiveTotal = 64 << 20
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

// opens reports whether head, the start of a file sniff took for a gzip or tar archive, holds a
// valid header. Text can start with the same bytes.
func opens(kind archiveKind, head []byte) bool {
	switch kind {
	case gzipStream:
		_, err := gzip.NewReader(bytes.NewReader(head))
		return !errors.Is(err, gzip.ErrHeader)
	case tarArchive:
		_, err := tar.NewReader(bytes.NewReader(head)).Next()
		return !errors.Is(err, tar.ErrHeader)
	}
	return true
}

// packed recognizes compressed formats the standard library cannot read or hushhound does not.
func packed(head []byte) bool {
	for _, magic := range []string{"\xfd7zXZ\x00", "7z\xbc\xaf\x27\x1c", "\x28\xb5\x2f\xfd", "Rar!\x1a\x07"} {
		if bytes.HasPrefix(head, []byte(magic)) {
			return true
		}
	}
	return len(head) >= 10 && bytes.HasPrefix(head, []byte("BZh")) && string(head[4:10]) == "1AY&SY"
}

// appendedZip reports whether a file that starts as something else ends with a zip archive, as a
// self-extracting program or an executable jar does. A comment after the archive may hide it if it
// is longer than a kilobyte.
func appendedZip(f io.ReaderAt, size int64) bool {
	tail := make([]byte, min(size, 1024))
	if _, err := f.ReadAt(tail, size-int64(len(tail))); err != nil && err != io.EOF || !bytes.Contains(tail, []byte("PK\x05\x06")) {
		return false
	}
	zr, err := zip.NewReader(f, size)
	return err == nil && len(zr.File) > 0
}

// startsPacked reports whether line, the first one of a file in a diff, is the start of an archive or
// a compressed file.
func startsPacked(line string) bool {
	head := []byte(line[:min(len(line), 4096)])
	kind := sniff(head)
	if kind == tarArchive && len(head) < 512 {
		return false // the header of a tar archive has 512 bytes and no line end
	}
	return kind != notArchive && opens(kind, head) || packed(head)
}

// packedNames are the usual names of archives and compressed files, for a diff that does not show
// how the file starts.
var packedNames = regexp.MustCompile(`(?i)\.(zip|jar|war|ear|aar|apk|whl|nupkg|docx|xlsx|pptx|tar|t?gz|t?xz|t?bz2|t?zst|7z|rar)$`)

type archiveBudget struct{ left int64 }

func (b *archiveBudget) take(n int64) bool {
	b.left -= n
	return b.left >= 0
}

var (
	errBudget     = errors.New("archive too large, too repetitive or too deeply nested; the rest was skipped")
	errUnreadable = errors.New("starts like an archive but cannot be opened as one; scanned as plain text")
	errOverlap    = errors.New("entries of this archive overlap, as in a zip bomb; the overlapping ones were skipped")
	errUnlisted   = errors.New("holds data that its list of entries leaves out; that was not scanned")
	errEncrypted  = errors.New("encrypted entries were not scanned")
	errAppended   = Note("a zip archive at its end was not opened; unpack it and scan the files")
)

// archiveWalk collects what one top-level archive yields.
type archiveWalk struct {
	s        *Scanner
	budget   archiveBudget // bytes to scan
	unpacked archiveBudget // bytes to decompress
	out      []Finding
	firstErr error
}

// metered reads until one of the archive's budgets is used up.
type metered struct {
	w       *archiveWalk
	budget  *archiveBudget
	r       io.Reader
	display string
}

func (m *metered) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if !m.budget.take(int64(n)) {
		err = fmt.Errorf("%s: %w", m.display, errBudget)
		m.w.fail(err)
		return 0, err
	}
	return n, err
}

func (w *archiveWalk) fail(err error) {
	if err != nil && w.firstErr == nil {
		w.firstErr = err
	}
}

// scanArchive scans the entries of the archive in f. display names it in findings; entries are
// shown as archive.zip!dir/file. opened is false if it is not an archive after all.
func (s *Scanner) scanArchive(f *os.File, size int64, display string, kind archiveKind) (found []Finding, opened bool, err error) {
	// what is scanned is also held to a multiple of the file's size: a few kilobytes of zip can
	// expand to a gigabyte that takes an hour to scan
	total := min(int64(maxArchiveTotal), max(minArchiveTotal, size*maxExpansion))
	w := &archiveWalk{s: s, budget: archiveBudget{left: total}, unpacked: archiveBudget{left: maxUnpacked}}
	if kind == zipArchive {
		opened = w.zip(f, size, display, 1)
		return w.out, opened, w.firstErr
	}
	head := make([]byte, 4096)
	n, _ := f.ReadAt(head, 0)
	if !opens(kind, head[:n]) {
		return nil, false, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, true, err
	}
	w.stream(f, display, kind, 1)
	return w.out, true, w.firstErr
}

// zip walks a zip archive, which needs random access. It returns false if it is not one.
func (w *archiveWalk) zip(r io.ReaderAt, size int64, display string, depth int) bool {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return false
	}
	overlapping := overlaps(zr.File, size)
	if !startsListed(r, zr.File) {
		w.fail(fmt.Errorf("%s: %w", display, errUnlisted))
	}
	for i, zf := range zr.File {
		if i >= maxEntries {
			w.fail(fmt.Errorf("%s: %w", display, errBudget))
			break
		}
		if zf.FileInfo().IsDir() && zf.UncompressedSize64 == 0 && zf.CompressedSize64 <= 2 {
			continue // two bytes are an empty deflate stream
		}
		if overlapping[i] {
			w.fail(fmt.Errorf("%s: %w", display, errOverlap))
			continue
		}
		if zf.Flags&1 != 0 {
			w.out = append(w.out, w.s.ScanPath(display+"!"+zf.Name)...)
			w.fail(fmt.Errorf("%s: %w", display, errEncrypted))
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			w.out = append(w.out, w.s.ScanPath(display+"!"+zf.Name)...)
			w.fail(fmt.Errorf("%s!%s: not scanned: %w", display, zf.Name, err))
			continue
		}
		w.entry(display, zf.Name, rc, int64(min(zf.UncompressedSize64, 1<<62)), depth)
		rc.Close()
	}
	return true
}

// overlaps returns the entries whose data overlaps that of an earlier one, or lies outside the
// file. Listing the same data many times makes a small zip take hours to scan.
func overlaps(files []*zip.File, size int64) map[int]bool {
	type part struct {
		start, end int64
		index      int
	}
	bad := map[int]bool{}
	var parts []part
	for i, zf := range files[:min(len(files), maxEntries)] {
		if zf.CompressedSize64 == 0 {
			continue
		}
		start, err := zf.DataOffset()
		if err != nil || zf.CompressedSize64 > uint64(size) {
			continue // opening or reading it reports the error
		}
		parts = append(parts, part{start, start + int64(zf.CompressedSize64), i})
	}
	sort.SliceStable(parts, func(a, b int) bool { return parts[a].start < parts[b].start })
	end := int64(0)
	for _, p := range parts {
		if p.start < end {
			bad[p.index] = true
			continue
		}
		end = p.end
	}
	return bad
}

// startsListed reports whether the entry at the very start of a zip is one of those it lists.
// Text between the first bytes and a zip appended to them would otherwise go unmentioned.
func startsListed(r io.ReaderAt, files []*zip.File) bool {
	var h [30]byte
	if _, err := r.ReadAt(h[:], 0); err != nil || string(h[:4]) != "PK\x03\x04" {
		return true // starts with something else, as a self-extracting program does
	}
	data := 30 + int64(h[26]) + int64(h[27])<<8 + int64(h[28]) + int64(h[29])<<8
	for _, zf := range files {
		if at, err := zf.DataOffset(); err == nil && at == data {
			return true
		}
	}
	return len(files) == 0
}

// stream walks a gzip or tar stream without holding it.
func (w *archiveWalk) stream(r io.Reader, display string, kind archiveKind, depth int) {
	if kind == tarArchive {
		w.tar(r, display, depth)
		return
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		w.fail(fmt.Errorf("%s: %w", display, err))
		return
	}
	defer gz.Close()
	br := bufio.NewReader(&metered{w, &w.unpacked, gz, display})
	head, _ := br.Peek(512)
	if sniff(head) == tarArchive && opens(tarArchive, head) {
		w.tar(br, display, depth)
	} else {
		// a single compressed file, config.json.gz, whose size the header does not give
		w.entry(display, trimGz(path.Base(display)), br, -1, depth)
	}
}

// entry scans one file inside an archive; n is its size as the archive states it, or -1. Only
// large sizes are believed: a small one could be a lie that hides the rest.
func (w *archiveWalk) entry(display, name string, rd io.Reader, n int64, depth int) {
	s := w.s
	inner := display + "!" + name
	if s.excluded(inner) || s.excluded(name) {
		return
	}
	w.out = append(w.out, s.ScanPath(inner)...)
	if n > MaxArchiveSize {
		s.tooLarge.Add(1)
		return
	}
	br := bufio.NewReaderSize(io.LimitReader(rd, MaxArchiveSize), 4096)
	head, _ := br.Peek(512)
	kind := sniff(head)
	if kind != notArchive && kind != zipArchive {
		if long, _ := br.Peek(4096); !opens(kind, long) {
			kind = notArchive
		}
	}
	if kind == notArchive && n > s.MaxFileSize {
		s.tooLarge.Add(1)
		return
	}
	body := &metered{w, &w.budget, br, display}
	switch {
	case kind == notArchive:
		if packed(head) {
			s.packed.Add(1)
		}
		w.text(body, inner)
	case depth >= maxArchiveDepth:
		w.fail(fmt.Errorf("%s: %w", inner, errBudget))
	case kind == zipArchive:
		w.nestedZip(body, inner, depth+1)
	default:
		w.stream(br, inner, kind, depth+1)
	}
}

// text scans up to MaxFileSize bytes and counts the file as too large if there are more.
func (w *archiveWalk) text(r io.Reader, display string) {
	limited := &io.LimitedReader{R: r, N: w.s.MaxFileSize}
	more, err := w.s.ScanReader(display, limited)
	w.out = append(w.out, more...)
	if err != nil {
		w.fail(fmt.Errorf("%s: %w", display, err))
		return
	}
	if limited.N == 0 {
		if n, _ := io.ReadFull(r, make([]byte, 1)); n > 0 {
			w.s.tooLarge.Add(1)
		}
	}
}

// nestedZip copies a zip found inside another archive to where it can be read at random:
// memory if it is small, a temporary file otherwise.
func (w *archiveWalk) nestedZip(r io.Reader, display string, depth int) {
	data, err := io.ReadAll(io.LimitReader(r, zipInMemory+1))
	if err != nil {
		w.fail(fmt.Errorf("%s: %w", display, err)) // a wrong checksum, say; what was read is still scanned
	}
	if len(data) <= zipInMemory {
		if !w.zip(bytes.NewReader(data), int64(len(data)), display, depth) {
			w.fail(fmt.Errorf("%s: %w", display, errUnreadable))
			w.text(bytes.NewReader(data), display)
		}
		return
	}
	tmp, err := os.CreateTemp("", "hushhound-*.zip")
	if err != nil {
		w.fail(err)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	// Unix lets go of the name now and of the data when the file is closed, so an interrupted scan
	// leaves nothing behind. Windows refuses, and the deferred call removes it.
	_ = os.Remove(tmp.Name())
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
	if !w.zip(tmp, info.Size(), display, depth) {
		w.fail(fmt.Errorf("%s: starts like a zip archive but cannot be opened as one; not scanned", display))
	}
}

func (w *archiveWalk) tar(r io.Reader, display string, depth int) {
	tr := tar.NewReader(r)
	for i := 0; ; i++ {
		h, err := tr.Next()
		if err == io.EOF {
			var rest nonZero // archives are padded with zeros after their end
			_, _ = io.Copy(&rest, r)
			if rest {
				w.fail(fmt.Errorf("%s: %w", display, errUnlisted))
			}
			return
		}
		if err != nil {
			w.fail(fmt.Errorf("%s: %w; the rest was not scanned", display, err))
			return
		}
		if i >= maxEntries {
			w.fail(fmt.Errorf("%s: %w", display, errBudget))
			return
		}
		switch h.Typeflag {
		case tar.TypeLink, tar.TypeSymlink, tar.TypeChar, tar.TypeBlock, tar.TypeDir, tar.TypeFifo, tar.TypeXGlobalHeader:
		default: // regular files, and rarer types that hold data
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

// nonZero is a writer that becomes true when it is given a byte other than zero.
type nonZero bool

func (z *nonZero) Write(p []byte) (int, error) {
	if !*z {
		for _, c := range p {
			if c != 0 {
				*z = true
				break
			}
		}
	}
	return len(p), nil
}
