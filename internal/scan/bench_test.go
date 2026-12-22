package scan

import (
	"os"
	"testing"
)

// BenchmarkDir scans the directory in HUSHHOUND_BENCH_DIR, such as $(go env GOROOT)/src.
func BenchmarkDir(b *testing.B) {
	d := os.Getenv("HUSHHOUND_BENCH_DIR")
	if d == "" {
		b.Skip()
	}
	s, _ := New(nil)
	for i := 0; i < b.N; i++ {
		s.ScanDir(d, false)
	}
}
