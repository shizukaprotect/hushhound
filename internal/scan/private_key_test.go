package scan_test

import (
	"encoding/base64"
	"testing"

	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

// keyBody returns lines of base64, as in an armored key.
func keyBody(seed int64, lines int) []string {
	out := make([]string, lines)
	for i := range out {
		out[i] = td.Rand(seed+int64(i), 64, td.Alnum+"+/")
	}
	return out
}

func TestPGPPrivateKey(t *testing.T) {
	dir := t.TempDir()
	armor := func(seed int64) string {
		return td.J("-----BEGIN PGP ", "PRIVATE KEY BLOCK-----") + "\n\n" + pemBody(keyBody(seed, 12)) + td.J("-----END PGP ", "PRIVATE KEY BLOCK-----") + "\n"
	}
	write(t, dir, "a.asc", armor(900))
	write(t, dir, "b.asc", armor(950))
	write(t, dir, "public.asc", td.J("-----BEGIN PGP ", "PUBLIC KEY BLOCK-----")+"\n\n"+pemBody(keyBody(970, 12)))
	fs := onlyRule(scanDir(t, dir), "private-key")
	if len(fs) != 2 {
		t.Fatalf("got %d private keys, want 2: %+v", len(fs), fs)
	}
	if fs[0].File != "a.asc" || fs[1].File != "b.asc" || fs[0].Fingerprint == fs[1].Fingerprint {
		t.Errorf("the two keys are not told apart: %+v", fs)
	}
}

// A Kubernetes secret or a CI variable holds a whole PEM file as one base64 value: 4,300
// characters for a 4096-bit RSA key, 8,600 for an 8192-bit one.
func TestLongBase64EncodedPrivateKey(t *testing.T) {
	for _, lines := range []int{25, 50, 99} {
		pem := pemKey("RSA ", keyBody(int64(1000*lines), lines)...)
		dir := t.TempDir()
		write(t, dir, "secret.yaml", "data:\n  ca.pem: "+base64.StdEncoding.EncodeToString([]byte(pem))+"\n")
		fs := scanDir(t, dir)
		if len(fs) != 1 || fs[0].RuleID != "private-key" || fs[0].Encoding != "base64" || fs[0].Line != 2 {
			t.Errorf("%d lines: %+v", lines, fs)
		}
	}
}

func pemBody(lines []string) string {
	s := ""
	for _, l := range lines {
		s += l + "\n"
	}
	return s
}
