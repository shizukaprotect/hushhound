// Package safefile writes reports. A scanned repository may hold a symbolic link where the
// report goes, such as hushhound.sarif, pointing at a file outside it.
package safefile

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Write creates or replaces the file at path with what write produces. The file appears whole
// or not at all, and a link at path is replaced, not followed, whatever it points to. Devices
// and pipes named directly, such as /dev/stdout, are written to. A private file can be read by
// its owner only.
func Write(path string, private bool, write func(io.Writer) error) error {
	mode := os.FileMode(0o666) // less the umask
	if private {
		mode = 0o600
	}
	info, err := os.Lstat(path)
	if strings.HasPrefix(path, "/dev/") || err == nil && !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		return finish(f, write)
	}
	var id [6]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"."+hex.EncodeToString(id[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := finish(f, write); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func finish(f *os.File, write func(io.Writer) error) error {
	err := write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
