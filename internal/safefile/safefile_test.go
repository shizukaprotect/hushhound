package safefile_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/safefile"
)

func text(s string) func(io.Writer) error {
	return func(w io.Writer) error { _, err := io.WriteString(w, s); return err }
}

func content(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWriteReplacesALink(t *testing.T) {
	dir := t.TempDir()
	victim, out := filepath.Join(dir, "victim"), filepath.Join(dir, "report")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, out); err != nil {
		t.Skip("no symbolic links here")
	}
	if err := safefile.Write(out, false, text("new")); err != nil {
		t.Fatal(err)
	}
	if content(t, victim) != "keep" || content(t, out) != "new" {
		t.Error("the link was followed")
	}
}

func TestFailedWriteKeepsTheOldFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report")
	if err := safefile.Write(out, true, text("old")); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(out); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("a private file has mode %v", info.Mode())
	}
	if err := safefile.Write(out, false, func(io.Writer) error { return errors.New("no") }); err == nil {
		t.Error("the error was lost")
	}
	if content(t, out) != "old" {
		t.Error("the old file is gone")
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Errorf("%d files left behind", len(files)-1)
	}
}
