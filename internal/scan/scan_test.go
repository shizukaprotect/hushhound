package scan_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/config"
	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func scanner(t *testing.T, cfg *config.Config) *scan.Scanner {
	t.Helper()
	s, err := scan.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rulesOf(fs []scan.Finding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID+"@"+f.File)
	}
	return ids
}

func TestScanDirWalk(t *testing.T) {
	dir := t.TempDir()
	tok := td.ChecksumToken("ghp_", 1)
	write(t, dir, "app/config.py", "x = 1\nGITHUB = \""+tok+"\"\n")
	write(t, dir, "app/ok.py", "GITHUB = \""+tok+"\"  # hushhound:allow\n")
	write(t, dir, ".env", "NOTHING=1\n")
	write(t, dir, ".env.example", "TOKEN=\n")
	write(t, dir, "node_modules/x/index.js", "t='"+tok+"'\n")
	write(t, dir, "bin.dat", "\x00\x01"+tok)

	fs, errs := scanner(t, nil).ScanDir(dir, false)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	got := strings.Join(rulesOf(fs), " ")
	if got != "dotenv-file@.env github-pat@app/config.py" {
		t.Fatalf("got %q", got)
	}
	if fs[1].Line != 2 || fs[1].Column != 11 {
		t.Errorf("position %d:%d, want 2:11", fs[1].Line, fs[1].Column)
	}
}

func TestSameSecretInAFileIsReportedOnce(t *testing.T) {
	tok := td.ChecksumToken("ghp_", 9)
	fs, err := scanner(t, nil).ScanReader("f", strings.NewReader("a "+tok+"\nb\nc "+tok+"\nd "+tok+"\n"))
	if err != nil || len(fs) != 1 || fs[0].Line != 1 || fs[0].Occurrences != 3 || fmt.Sprint(fs[0].Lines) != "[1 3 4]" {
		t.Fatalf("got %+v %v", fs, err)
	}
}

func TestConfigAllowAndDisable(t *testing.T) {
	dir := t.TempDir()
	tok := td.ChecksumToken("ghp_", 2)
	write(t, dir, "docs/guide.md", tok+"\n")
	write(t, dir, "src/a.txt", tok+"\n")
	write(t, dir, "src/.env", "")
	write(t, dir, config.FileName, `{"disable":["dotenv-file"],"allow":{"paths":["docs/"],"regexes":["^nothing$"]}}`)
	cfg, err := config.Load(filepath.Join(dir, config.FileName))
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := scanner(t, cfg).ScanDir(dir, false)
	if got := strings.Join(rulesOf(fs), " "); got != "github-pat@src/a.txt" {
		t.Fatalf("got %q", got)
	}
}

func TestConfigRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "c.json", `{"disabled":["jwt"]}`)
	if _, err := config.Load(filepath.Join(dir, "c.json")); err == nil {
		t.Fatal("a typo in the config must be an error, not silently ignored")
	}
}

func TestCustomRule(t *testing.T) {
	cfg := &config.Config{Custom: []config.CustomRule{{ID: "acme", Regex: `\b(acme_[a-z0-9]{12})\b`, Group: 1, Keywords: []string{"ACME_"}}}}
	fs := scanner(t, cfg).ScanLine("f", 1, "key = acme_0123456789ab")
	if len(fs) != 1 || fs[0].RuleID != "acme" || fs[0].Secret != "acme_0123456789ab" {
		t.Fatalf("got %+v", fs)
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"*.min.js", "a/b/c.min.js", true},
		{"docs/", "docs/x/y.md", true},
		{"docs/", "src/docs.md", false},
		{"**/testdata/**", "pkg/testdata/a.txt", true},
		{"src/*.go", "src/a.go", true},
		{"src/*.go", "src/x/a.go", false},
		{"vendor", "vendor/a/b.go", true},
		{"belgeler/türkçe/", "belgeler/türkçe/a.md", true},
		{"*.şablon", "a/b.şablon", true},
		{"文档/**", "文档/a/b.md", true},
		{"d?ğer/", "diğer/a", true},
		{"a\xffb/", "a\xffb/c", true},
		{"/build/", "build/a.js", true},
		{"/build/", "src/build/a.js", false},
		{"/vendor", "vendor/a.go", true},
		{"/vendor", "x/vendor/a.go", false},
		{"/*.lock", "yarn.lock", true},
		{"/*.lock", "a/yarn.lock", false},
		{"/src/**/gen", "src/a/b/gen/x.go", true},
		{"pages/[id].js", "pages/[id].js", true},
		{"pages/[id].js", "pages/i.js", false},
	}
	for _, c := range cases {
		if got := config.Glob(c.glob).MatchString(c.path); got != c.want {
			t.Errorf("Glob(%q) on %q = %v, want %v", c.glob, c.path, got, c.want)
		}
	}
}

func TestHistoryFindsRemovedSecretAtOldestCommit(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	tok := td.ChecksumToken("ghp_", 3)
	write(t, dir, "a.txt", "hello\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "one")
	write(t, dir, "a.txt", "hello\n"+tok+"\n")
	write(t, dir, ".env", "X=1\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "two: oops")
	leak := git(t, dir, "rev-parse", "HEAD")
	// the same secret again in another file, then everything removed
	write(t, dir, "b.txt", "again "+tok+"\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "three")
	git(t, dir, "rm", "-q", "a.txt", "b.txt", ".env")
	git(t, dir, "commit", "-qm", "four: cleanup")

	// the working tree is clean now
	if fs, _ := scanner(t, nil).ScanDir(dir, true); len(fs) != 0 {
		t.Fatalf("working tree should be clean, got %v", rulesOf(fs))
	}
	fs, err := scanner(t, nil).ScanHistory(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rulesOf(fs), " "); got != "dotenv-file@.env github-pat@a.txt" {
		t.Fatalf("got %q", got)
	}
	for _, f := range fs {
		if f.Commit != leak || f.Author != "Test" {
			t.Errorf("%s reported at %s by %s, want %s", f.RuleID, f.Commit, f.Author, leak)
		}
	}
	if fs[1].Line != 2 {
		t.Errorf("line %d, want 2", fs[1].Line)
	}
}

func TestStaged(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	tok := td.ChecksumToken("npm_", 4)
	// an added line that itself starts with "++ " must not be taken for a diff header
	write(t, dir, "notes.txt", "++ "+tok+"\nplain\n")
	write(t, dir, "unstaged.txt", tok+"\n")
	write(t, dir, "id_rsa", "x\n")
	git(t, dir, "add", "notes.txt", "id_rsa")
	fs, err := scanner(t, nil).ScanStaged(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rulesOf(fs), " "); got != "private-key-file@id_rsa npm-token@notes.txt" {
		t.Fatalf("got %q", got)
	}
}

func TestBaseline(t *testing.T) {
	dir := t.TempDir()
	fs := scanner(t, nil).ScanLine("f", 1, "t = "+td.ChecksumToken("ghp_", 5))
	path := filepath.Join(dir, "baseline.json")
	if err := scan.WriteBaseline(path, fs); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "ghp_") {
		t.Fatal("the baseline must not contain the secret")
	}
	known, err := scan.LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := scan.Filter(fs, known, rules.Low); len(left) != 0 {
		t.Fatalf("baseline did not filter: %v", left)
	}
	// another token is new, wherever it is
	for _, line := range []string{"other = " + td.ChecksumToken("ghp_", 6), "t = " + td.ChecksumToken("ghp_", 6)} {
		if left, _ := scan.Filter(scanner(t, nil).ScanLine("f", 1, line), known, rules.Low); len(left) != 1 {
			t.Fatalf("%q: a new secret must not be filtered", line)
		}
	}
	if left, _ := scan.Filter(scanner(t, nil).ScanLine("g", 1, "t = "+td.ChecksumToken("ghp_", 5)), known, rules.Low); len(left) != 1 {
		t.Fatal("the same secret in another file is new")
	}
}

// A fingerprint must not let anyone test guesses for a password: it may depend on where the
// password is, never on what it is.
func TestFingerprintsSayNothingAboutAPassword(t *testing.T) {
	s := scanner(t, nil)
	a := s.ScanLine("app/settings.py", 3, `DB_PASSWORD = "`+td.Rand(31, 20, td.Alnum)+`"`)
	b := s.ScanLine("app/settings.py", 9, `DB_PASSWORD = "`+td.Rand(32, 20, td.Alnum)+`"`)
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("want one finding each: %+v %+v", a, b)
	}
	if a[0].Fingerprint != b[0].Fingerprint {
		t.Error("the fingerprint changed with the value")
	}
	if c := s.ScanLine("app/settings.py", 3, `API_PASSWORD = "`+td.Rand(31, 20, td.Alnum)+`"`); c[0].Fingerprint == a[0].Fingerprint {
		t.Error("a different name is a different place")
	}
	// two values under one name in one file are told apart by order
	two, _ := s.ScanReader("app/settings.py", strings.NewReader(`DB_PASSWORD = "`+td.Rand(31, 20, td.Alnum)+"\"\nDB_PASSWORD = \""+td.Rand(32, 20, td.Alnum)+"\"\n"))
	if len(two) != 2 || two[0].Fingerprint == two[1].Fingerprint {
		t.Errorf("two findings, two fingerprints: %+v", two)
	}
}

func TestOldBaselineIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	for _, v := range []string{"1", "2"} {
		if err := os.WriteFile(path, []byte(`{"version": `+v+`, "fingerprints": ["6bb2686d58d8dbc3065050fb"]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := scan.LoadBaseline(path); err == nil || !strings.Contains(err.Error(), "--write-baseline") {
			t.Fatalf("a version %s baseline must be refused with a way forward: %v", v, err)
		}
	}
}

func TestRedact(t *testing.T) {
	tok := td.ChecksumToken("ghp_", 7)
	r := scan.Redact(tok)
	if strings.Contains(r, tok[4:]) || !strings.HasPrefix(r, "ghp_") || !strings.Contains(r, "40 chars") {
		t.Fatalf("redacted %q", r)
	}
	if scan.Redact("short") != "*****" {
		t.Fatal("short values are fully masked")
	}
}

func TestIsTestPath(t *testing.T) {
	yes := []string{"pkg/a_test.go", "src/app.test.ts", "web/x.spec.jsx", "tests/conf.py", "test_auth.py",
		"spec/models/user_spec.rb", "src/test/java/AppTest.java", "a/__mocks__/b.js", "internal/testdata/x.txt",
		"fixtures/creds.yml", "e2e/login.cy.js", "src/LoginTests.kt", "Test.java", "app/test.cs", "src/login_test.swift", "src/HTTPTest.scala"}
	no := []string{"main.go", "src/latest.py", "contest/x.go", "attestation.go", "docs/guide.md", "testimony.txt", "config/prod.yml",
		"src/Latest.java", "App/Contest.swift", "src/Attest.kt", "src/Protests.cs", "src/latest.scala"}
	for _, p := range yes {
		if !scan.IsTestPath(p) {
			t.Errorf("%s should be a test path", p)
		}
	}
	for _, p := range no {
		if scan.IsTestPath(p) {
			t.Errorf("%s should not be a test path", p)
		}
	}
}

func TestTestFilesAreLowExceptVerifiedTokens(t *testing.T) {
	s := scanner(t, nil)
	pw := "postgres://app:" + td.Rand(90, 20, td.Alnum) + "@db.internal/app"
	if fs := s.ScanLine("tests/settings.py", 1, pw); len(fs) != 1 || fs[0].Severity != "low" || !fs[0].InTest {
		t.Fatalf("test file: %+v", fs)
	}
	if fs := s.ScanLine("app/settings.py", 1, pw); len(fs) != 1 || fs[0].Severity != "high" || fs[0].InTest {
		t.Fatalf("app file: %+v", fs)
	}
	// a checksum-valid GitHub token is real wherever it is committed
	if fs := s.ScanLine("tests/conftest.py", 1, "T = '"+td.ChecksumToken("ghp_", 91)+"'"); len(fs) != 1 || fs[0].Severity != "high" {
		t.Fatalf("verified token in a test: %+v", fs)
	}
	s.KeepTestSeverity = true
	if fs := s.ScanLine("tests/settings.py", 1, pw); fs[0].Severity != "high" {
		t.Fatal("--keep-test-severity keeps the rule's severity")
	}
}

func TestPrivateKeysGetTheirOwnFingerprints(t *testing.T) {
	head := "-----BEGIN " + "PRIVATE KEY-----"
	body := func(seed int64) string { return td.Rand(seed, 64, td.Alnum+"+/") }
	text := head + "\n" + body(1) + "\n-----END PRIVATE KEY-----\n\n" + head + "\n" + body(2) + "\n-----END PRIVATE KEY-----\n"
	fs, err := scanner(t, nil).ScanReader("keys.txt", strings.NewReader(text))
	if err != nil || len(fs) != 2 || fs[0].Fingerprint == fs[1].Fingerprint || fs[1].Line != 5 {
		t.Fatalf("two different keys must be two findings: %+v %v", fs, err)
	}
	// the same key twice is still one finding
	same := head + "\n" + body(3) + "\n" + head + "\n" + body(3) + "\n"
	if fs, _ := scanner(t, nil).ScanReader("k", strings.NewReader(same)); len(fs) != 1 || fs[0].Occurrences != 2 {
		t.Fatalf("one key twice: %+v", fs)
	}
}

func TestClassifierFindsWhatNoRuleDescribes(t *testing.T) {
	s, err := scan.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	value := td.Rand(7, 32, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
	line := `SESSION_SIG = "` + value + `"`
	var got []scan.Finding
	for _, f := range s.ScanLine("app/settings.py", 1, line) {
		if f.RuleID == scan.MLRuleID {
			got = append(got, f)
		}
	}
	if len(got) != 1 || got[0].Severity != "medium" || got[0].Secret != value || got[0].Confidence < s.ML.Medium {
		t.Fatalf("classifier findings: %+v", got)
	}

	// Tutorial passwords are not machine-generated: never medium, and only reported with MLAll.
	doc := `user = User(name="john", password="` + td.J("sec", "ret") + `")`
	for _, f := range s.ScanLine("docs/tutorial.md", 1, doc) {
		t.Errorf("default mode reported %+v", f)
	}
	s.MLAll = true
	for _, f := range s.ScanLine("docs/tutorial.md", 1, doc) {
		if f.Severity != "low" {
			t.Errorf("tutorial password reported as %s", f.Severity)
		}
	}

	// `disable: [ml-secret]` turns the classifier off.
	s2, _ := scan.New(&config.Config{Disable: []string{scan.MLRuleID}})
	if s2.ML != nil || len(s2.ScanLine("app/settings.py", 1, line)) != 0 {
		t.Error("disabled classifier still ran")
	}
}

// allow.regexes applies to the classifier's findings too, and counts what it left out once.
func TestAllowedValuesFromTheClassifier(t *testing.T) {
	value := td.Rand(9, 24, td.Alnum)
	line := "db_password = \"" + value + "\""
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(`{"disable": ["generic-secret"], "allow": {"regexes": ["^`+value[:8]+`"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := scanner(t, cfg)
	s.MLAll = true
	if fs := s.ScanLine("a.py", 1, line+line); len(fs) != 0 || s.Silenced() != 1 {
		t.Errorf("%v, silenced %d, want no findings and 1", rulesOf(fs), s.Silenced())
	}
	plain := scanner(t, nil)
	plain.MLAll = true
	if fs := plain.ScanLine("a.py", 1, line); len(fs) == 0 {
		t.Error("without the allowlist the value must be found, or this tests nothing")
	}
}
