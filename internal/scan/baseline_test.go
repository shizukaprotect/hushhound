package scan_test

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

// saved writes findings to a baseline file and reads it back.
func saved(t *testing.T, fs []scan.Finding) map[string]bool {
	t.Helper()
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := scan.WriteBaseline(path, fs); err != nil {
		t.Fatal(err)
	}
	known, err := scan.LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	return known
}

// left returns the secrets still reported with the baseline, in order.
func left(t *testing.T, fs []scan.Finding, known map[string]bool) string {
	t.Helper()
	out, _ := scan.Filter(fs, known, rules.Low)
	var s []string
	for _, f := range out {
		s = append(s, f.Secret)
	}
	return strings.Join(s, " ")
}

func scanDir(t *testing.T, dir string) []scan.Finding {
	t.Helper()
	fs, errs := scanner(t, nil).ScanDir(dir, true)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return fs
}

func keyLine(k string) string { return "k = \"" + k + "\"\n" }

// urlLine holds a password a person chose; its place is the rule, the file and the name.
func urlLine(pw string) string { return "DB_URL = \"postgres://app:" + pw + "@db.prod.internal/x\"\n" }

// A baseline must never hide a new generated key, whatever happens around the known one.
func TestBaselineDoesNotHideANewKey(t *testing.T) {
	old, fresh := td.ChecksumToken("ghp_", 51), td.ChecksumToken("ghp_", 52)
	dir := newRepo(t)
	write(t, dir, "a.py", keyLine(old))
	commit(t, dir, "old")
	known := saved(t, scanDir(t, dir))
	knownHistory := saved(t, scanHistory(t, dir))
	if got := left(t, scanDir(t, dir), known) + left(t, scanHistory(t, dir), knownHistory); got != "" {
		t.Fatalf("the known key is still reported: %q", got)
	}

	for name, content := range map[string]string{
		"added below": keyLine(old) + keyLine(fresh),
		"added above": keyLine(fresh) + keyLine(old),
		"replaced":    keyLine(fresh),
		"moved":       "x = 1\n\n" + keyLine(fresh),
	} {
		write(t, dir, "a.py", content)
		if got := left(t, scanDir(t, dir), known); got != fresh {
			t.Errorf("scan, %s: got %q", name, got)
		}
		if got := left(t, scanStaged(t, dir), known); got != fresh {
			t.Errorf("staged, %s: got %q", name, got)
		}
	}
	write(t, dir, "a.py", keyLine(fresh))
	commit(t, dir, "fresh")
	if got := left(t, scanHistory(t, dir), knownHistory); got != fresh {
		t.Errorf("history: got %q", got)
	}
}

// A password is identified by its place. When one is added next to a known one, both are
// reported: silence would hide it, and naming only one could name the wrong one.
func TestBaselineWithPasswords(t *testing.T) {
	const old, fresh = "Zeytin-Dali.77", "Kirmizi-Balkon.31"
	dir := newRepo(t)
	write(t, dir, "a.py", urlLine(old))
	commit(t, dir, "old")
	fs := scanDir(t, dir)
	if len(fs) != 1 {
		t.Fatalf("want one finding: %v", rulesOf(fs))
	}
	known, knownHistory := saved(t, fs), saved(t, scanHistory(t, dir))

	write(t, dir, "a.py", "x = 1\n"+urlLine(old))
	if got := left(t, scanDir(t, dir), known); got != "" {
		t.Errorf("the known password moved down a line: got %q", got)
	}
	write(t, dir, "a.py", urlLine(fresh)+urlLine(old))
	out, unsure := scan.Filter(scanDir(t, dir), known, rules.Low)
	if len(out) != 2 || unsure != 1 {
		t.Errorf("scan: %d findings, %d unsure, want 2 and 1", len(out), unsure)
	}
	if got := left(t, scanStaged(t, dir), known); got != fresh {
		t.Errorf("staged, added above: got %q", got)
	}
	write(t, dir, "a.py", urlLine(old)+urlLine(fresh))
	if got := left(t, scanStaged(t, dir), known); got != fresh {
		t.Errorf("staged, added below: got %q", got)
	}
	write(t, dir, "a.py", urlLine(fresh))
	commit(t, dir, "fresh")
	if got := left(t, scanHistory(t, dir), knownHistory); !strings.Contains(got, fresh) {
		t.Errorf("history: got %q", got)
	}
}

// Findings below --min-severity are not in a baseline written with it, so they must not make
// the ones that are look new.
func TestBaselineIgnoresPeersBelowMinSeverity(t *testing.T) {
	s := scanner(t, nil)
	s.MLAll = true
	fs, err := s.ScanReader("a.py", strings.NewReader("password = \"Zeytin-Dali.77xQ\"\npassword = \"balkon\"\npassword = \"kedi1234\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	var medium []scan.Finding
	for _, f := range fs {
		if f.Severity != rules.Low {
			medium = append(medium, f)
		}
	}
	if len(medium) == 0 || len(medium) == len(fs) {
		t.Skipf("the classifier no longer splits these: %v", rulesOf(fs))
	}
	if out, _ := scan.Filter(medium, saved(t, medium), rules.Medium); len(out) != 0 {
		t.Errorf("still reported: %v", rulesOf(out))
	}
}

func pemKey(kind string, lines ...string) string {
	return "-----BEGIN " + kind + "PRIVATE KEY-----\n" + strings.Join(lines, "\n") + "\n-----END " + kind + "PRIVATE KEY-----\n"
}

// Unencrypted OpenSSH keys share their whole first line.
func TestOpenSSHKeysAreToldApart(t *testing.T) {
	first := base64.StdEncoding.EncodeToString([]byte("openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x003\x00"))
	key := func(seed int64) string {
		return pemKey("OPENSSH ", first, td.Rand(seed, 70, td.Alnum), td.Rand(seed+100, 70, td.Alnum))
	}
	s := scanner(t, nil)
	a, _ := s.ScanReader("k", strings.NewReader(key(1)))
	both, _ := s.ScanReader("k", strings.NewReader(key(1)+key(2)))
	if len(a) != 1 || len(both) != 2 {
		t.Fatalf("got %d and %d findings, want 1 and 2", len(a), len(both))
	}
	if out, _ := scan.Filter(both, saved(t, a), rules.Low); len(out) != 1 || out[0].Line != 6 {
		t.Errorf("the second key must still be reported: %+v", out)
	}
}

// A key on one line, as in a service account's JSON file, is read from that line.
func TestOneLinePrivateKeysAreToldApart(t *testing.T) {
	line := func(seed int64) string {
		return `"private_key": "` + strings.ReplaceAll(pemKey("", td.Rand(seed, 64, td.Alnum), td.Rand(seed+100, 64, td.Alnum)), "\n", `\n`) + "\"\n"
	}
	s := scanner(t, nil)
	a, _ := s.ScanReader("k.json", strings.NewReader(line(1)))
	b, _ := s.ScanReader("k.json", strings.NewReader(line(2)))
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("got %v and %v", rulesOf(a), rulesOf(b))
	}
	if a[0].Fingerprint == b[0].Fingerprint {
		t.Error("two keys, one fingerprint")
	}
}

// A key that ends on the line it starts on is that line: what follows it is not part of it.
func TestShortOneLineKeysAreNotJoinedToTheNextLine(t *testing.T) {
	key := "-----BEGIN " + "PRIVATE KEY-----" + td.Rand(5, 30, td.Alnum) + "-----END " + "PRIVATE KEY-----"
	text := "a = \"" + key + "\"\nfirst()\nb = \"" + key + "\"\nsecond()\n"
	fs, err := scanner(t, nil).ScanReader("keys.md", strings.NewReader(text))
	if err != nil || len(fs) != 1 || fs[0].Occurrences != 2 {
		t.Fatalf("one key twice must be one finding: %+v %v", fs, err)
	}
}

// ":1:x.py" means something else to git than the file "1:x.py".
func TestStagedBaselineWithAnOddFileName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a file name cannot hold a colon")
	}
	dir := newRepo(t)
	const name = "1:x.py"
	write(t, dir, name, urlLine("Zeytin-Dali.77"))
	commit(t, dir, "old")
	known := saved(t, scanDir(t, dir))
	write(t, dir, name, urlLine("Zeytin-Dali.77")+urlLine("Kirmizi-Balkon.31"))
	if got := left(t, scanStaged(t, dir), known); got != "Kirmizi-Balkon.31" {
		t.Errorf("got %q", got)
	}
}

// What is published about a value must not let anybody test guesses, whichever rule found it.
func TestFingerprintsOfGuessableValuesUnderProviderRules(t *testing.T) {
	sum := func(pw string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(pw))) }
	s := scanner(t, nil)
	for name, line := range map[string]func(pw string) string{
		"sha256":        func(pw string) string { return `ADMIN_PASSWORD_SHA256 = "` + sum(pw) + `"` },
		"sentry sha256": func(pw string) string { return `sentry_password = "` + sum(pw) + `"` },
		"facebook md5":  func(pw string) string { return `facebook_password = "` + sum(pw)[:32] + `"` },
		"discord":       func(pw string) string { return `discord_password = "` + pw + `-discord-bot-prod-main"` },
		"aws sha1": func(pw string) string {
			return `aws_secret_password = "` + fmt.Sprintf("%x", sha1.Sum([]byte(pw))) + `"`
		},
		"slack": func(pw string) string { return `bot_id = "xoxb-` + pw + `-dev-workspace"` },
	} {
		a, b := s.ScanLine("a.py", 1, line("summer2024")), s.ScanLine("a.py", 1, line("winter2025"))
		if len(a) != 1 || len(b) != 1 {
			t.Logf("%s: not found by one rule (%v, %v)", name, rulesOf(a), rulesOf(b))
			continue
		}
		if a[0].Fingerprint != b[0].Fingerprint {
			t.Errorf("%s (%s): the fingerprint depends on the password", name, a[0].RuleID)
		}
		if got := a[0].Redacted(); got != "******" {
			t.Errorf("%s: shown as %s", name, got)
		}
	}
	// Slack's own tokens end in enough randomness to be told apart
	real := func(seed int64) string {
		return "t = xoxb-" + td.Rand(seed, 12, "0123456789") + "-" + td.Rand(seed+9, 24, td.Alnum)
	}
	x, y := s.ScanLine("a.py", 1, real(1)), s.ScanLine("a.py", 1, real(2))
	if len(x) != 1 || len(y) != 1 || x[0].Fingerprint == y[0].Fingerprint {
		t.Errorf("two Slack tokens: %v %v", rulesOf(x), rulesOf(y))
	}
}
