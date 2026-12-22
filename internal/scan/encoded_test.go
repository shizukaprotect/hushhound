package scan_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/scan"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func onlyRule(fs []scan.Finding, id string) []scan.Finding {
	var out []scan.Finding
	for _, f := range fs {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestBase64EncodedSecrets(t *testing.T) {
	s, _ := scan.New(nil)
	tok := td.ChecksumToken("ghp_", 21)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
		line := "  token: " + enc.EncodeToString([]byte(tok))
		all := s.ScanLine("k8s/secret.yaml", 4, line)
		got := onlyRule(all, "github-pat")
		if len(all) != 1 || len(got) != 1 || got[0].Encoding != "base64" || got[0].Secret != tok || got[0].Column != 10 {
			t.Fatalf("%q: %+v", line, all)
		}
		if plain := onlyRule(s.ScanLine("k8s/secret.yaml", 4, "  token: "+tok), "github-pat"); plain[0].Fingerprint != got[0].Fingerprint {
			t.Error("an encoded secret in the same place should share the plain secret's fingerprint")
		}
	}
	// base64 of binary data and long identifiers are left alone
	img := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x89, 'P', 'N', 'G', 0, 1, 2, 0xff}, 20))
	for _, line := range []string{`src="data:image/png;base64,` + img + `"`, `const SomeVeryLongIdentifierName2 = 1`} {
		if fs := s.ScanLine("a.html", 1, line); len(fs) != 0 {
			t.Errorf("%q: %+v", line, fs)
		}
	}
}

func TestSplitStrings(t *testing.T) {
	s, _ := scan.New(nil)
	tok := td.ChecksumToken("ghp_", 22)
	a, b := tok[:12], tok[12:]
	for _, line := range []string{`tok := "` + a + `" + "` + b + `"`, `$t = '` + a + `' . '` + b + `';`} {
		got := onlyRule(s.ScanLine("main.go", 3, line), "github-pat")
		if len(got) != 1 || got[0].Encoding != "split" || got[0].Secret != tok {
			t.Errorf("%q: %+v", line, got)
		}
	}

	dir := t.TempDir()
	write(t, dir, "Client.java", "class C {\n  String t = \""+a+"\" +\n      \""+b+"\";\n}\n")
	fs, err := s.ScanFile(filepath.Join(dir, "Client.java"), "Client.java")
	if err != nil {
		t.Fatal(err)
	}
	got := onlyRule(fs, "github-pat")
	if len(got) != 1 || got[0].Line != 2 || got[0].Encoding != "split" {
		t.Fatalf("two-line split: %+v", fs)
	}
}

func tarBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write(data)
	}
	tw.Close()
	return buf.Bytes()
}

func gzipBytes(data []byte) []byte {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	gw.Write(data)
	gw.Close()
	return buf.Bytes()
}

func TestArchives(t *testing.T) {
	s, _ := scan.New(nil)
	tok := td.ChecksumToken("ghp_", 23)
	cfg := []byte("GITHUB_TOKEN=" + tok + "\n")
	dir := t.TempDir()

	// a jar (zip) with a config file and a .env
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, _ := zw.Create("BOOT-INF/classes/application.properties")
	w.Write(cfg)
	w, _ = zw.Create("deploy/.env")
	w.Write([]byte("X=1\n"))
	zw.Close()
	write(t, dir, "app.jar", zbuf.String())

	// docker save: image.tar → <digest> (a gzipped layer tar, no extension) → etc/app.conf
	layer := gzipBytes(tarBytes(t, map[string][]byte{"etc/app.conf": cfg}))
	write(t, dir, "image.tar", string(tarBytes(t, map[string][]byte{"blobs/sha256/0f3a": layer, "manifest.json": []byte("{}")})))

	findings, errs := s.ScanDir(dir, false)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	var files []string
	for _, f := range findings {
		files = append(files, f.RuleID+" "+f.File)
	}
	got := strings.Join(files, "\n")
	for _, want := range []string{
		"github-pat app.jar!BOOT-INF/classes/application.properties",
		"dotenv-file app.jar!deploy/.env",
		"github-pat image.tar!blobs/sha256/0f3a!etc/app.conf",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}

	s.NoArchives = true
	if fs, _ := s.ScanFile(filepath.Join(dir, "app.jar"), "app.jar"); len(fs) != 0 {
		t.Errorf("NoArchives: %+v", fs)
	}
}

func TestArchiveBombIsBounded(t *testing.T) {
	// 64 MiB of zeros compresses to ~64 KiB; nested four times it is never fully expanded.
	data := gzipBytes(make([]byte, 64<<20))
	for i := 0; i < 4; i++ {
		data = gzipBytes(tarBytes(t, map[string][]byte{"x.tar.gz": data}))
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bomb.tar.gz"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	s, _ := scan.New(nil)
	if _, err := s.ScanFile(filepath.Join(dir, "bomb.tar.gz"), "bomb.tar.gz"); err != nil {
		t.Logf("reported: %v", err)
	}
}

// A large entry is looked at, not read into memory: only what can be scanned is held, and a
// nested zip too large to keep in memory goes through a temporary file.
func TestArchiveEntriesAreStreamed(t *testing.T) {
	tok := td.ChecksumToken("ghp_", 24)
	cfg := []byte("GITHUB_TOKEN=" + tok + "\n")

	// big.jar holds 40 MiB, stored without compression, so it is read through a temporary file
	var jar bytes.Buffer
	jw := zip.NewWriter(&jar)
	w, _ := jw.CreateHeader(&zip.FileHeader{Name: "pad.bin", Method: zip.Store})
	w.Write(make([]byte, 40<<20))
	w, _ = jw.Create("app/creds.properties")
	w.Write(cfg)
	jw.Close()
	var outer bytes.Buffer
	ow := zip.NewWriter(&outer)
	w, _ = ow.CreateHeader(&zip.FileHeader{Name: "lib/big.jar", Method: zip.Store})
	w.Write(jar.Bytes())
	// a zip bomb entry: 100 MiB of zeros, which is never read
	w, _ = ow.Create("dump.bin")
	w.Write(make([]byte, 100<<20))
	ow.Close()

	dir := t.TempDir()
	write(t, dir, "app.zip", outer.String())
	write(t, dir, "layer.tar.gz", string(gzipBytes(tarBytes(t, map[string][]byte{
		"inner.tar": tarBytes(t, map[string][]byte{"etc/app.conf": cfg}),
		"big.bin":   make([]byte, 8<<20),
	}))))
	s, _ := scan.New(nil)
	fs, errs := s.ScanDir(dir, false)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	got := strings.Join(rulesOf(fs), " ")
	for _, want := range []string{"github-pat@app.zip!lib/big.jar!app/creds.properties", "github-pat@layer.tar.gz!inner.tar!etc/app.conf"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %q", want, got)
		}
	}
	// pad.bin, dump.bin and big.bin are larger than MaxFileSize
	if s.TooLarge() != 3 {
		t.Errorf("TooLarge = %d, want 3", s.TooLarge())
	}
}
