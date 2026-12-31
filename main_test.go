package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"github.com/shizukaprotect/hushhound/internal/scan"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func leakyDir(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	tok := td.ChecksumToken("ghp_", 100)
	if err := os.WriteFile(filepath.Join(dir, "deploy.sh"), []byte("export GH="+tok+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, tok
}

func TestExitCodesAndRedaction(t *testing.T) {
	dir, tok := leakyDir(t)
	code, out, _ := runCLI("scan", "--no-git", dir)
	if code != exitFindings {
		t.Fatalf("exit %d, want %d", code, exitFindings)
	}
	if strings.Contains(out, tok) || !strings.Contains(out, "deploy.sh:1:11") {
		t.Fatalf("output must name the place and hide the secret:\n%s", out)
	}
	if code, _, _ := runCLI("scan", "--no-git", "--exit-zero", dir); code != exitClean {
		t.Fatalf("--exit-zero gave %d", code)
	}
	if code, _, _ := runCLI("scan", "--no-git", "--min-severity", "high", t.TempDir()); code != exitClean {
		t.Fatal("an empty directory is clean")
	}
	if code, _, _ := runCLI("scan", "--format", "xml", dir); code != exitError {
		t.Fatal("a bad flag value is an error")
	}
	if code, _, _ := runCLI("scan", "/does/not/exist"); code != exitError {
		t.Fatal("a missing path is an error")
	}
}

func TestScanOneFile(t *testing.T) {
	dir, _ := leakyDir(t)
	code, out, errs := runCLI("scan", "--format", "json", filepath.Join(dir, "deploy.sh"))
	if code != exitFindings || !strings.Contains(out, "github-pat") {
		t.Fatalf("scanning a single file: exit %d, %s %s", code, out, errs)
	}
}

func TestJSONAndSARIF(t *testing.T) {
	dir, tok := leakyDir(t)
	_, out, _ := runCLI("scan", "--no-git", "--format", "json", dir)
	var findings []map[string]any
	if err := json.Unmarshal([]byte(out), &findings); err != nil || len(findings) != 1 {
		t.Fatalf("json: %v %s", err, out)
	}
	if findings[0]["rule"] != "github-pat" || strings.Contains(out, tok) {
		t.Fatalf("json finding: %v", findings[0])
	}

	_, out, _ = runCLI("scan", "--no-git", "--format", "sarif", dir)
	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }    `json:"artifactLocation"`
						Region           struct{ StartLine int } `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &sarif); err != nil {
		t.Fatal(err)
	}
	r := sarif.Runs[0].Results[0]
	if sarif.Version != "2.1.0" || r.RuleID != "github-pat" || r.Level != "error" ||
		r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "deploy.sh" || r.Locations[0].PhysicalLocation.Region.StartLine != 1 {
		t.Fatalf("sarif: %+v", sarif)
	}
}

func TestGitHubAnnotations(t *testing.T) {
	dir, tok := leakyDir(t)
	_, out, _ := runCLI("scan", "--no-git", "--format", "github", dir)
	if !strings.HasPrefix(out, "::error file=deploy.sh,line=1,col=11,title=hushhound%3A github-pat::") || strings.Contains(out, tok) {
		t.Fatalf("annotation: %q", out)
	}
}

func TestMarkdown(t *testing.T) {
	dir, tok := leakyDir(t)
	_, out, _ := runCLI("scan", "--no-git", "--format", "markdown", dir)
	if !strings.Contains(out, "| HIGH | `deploy.sh:1` | GitHub personal access token (classic) (`github-pat`) |") || strings.Contains(out, tok) {
		t.Fatalf("markdown: %s", out)
	}
	_, out, _ = runCLI("scan", "--no-git", "--format", "markdown", t.TempDir())
	if !strings.Contains(out, "no secrets found") {
		t.Fatal(out)
	}
}

func TestCSV(t *testing.T) {
	dir, tok := leakyDir(t)
	code, out, _ := runCLI("scan", "--no-git", "--format", "csv", dir)
	if code != 1 || strings.Contains(out, tok) {
		t.Fatalf("csv: code %d, secret leaked or wrong: %s", code, out)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("csv parse: %v %q", err, out)
	}
	if rows[0][0] != "severity" || rows[1][0] != "high" || rows[1][1] != "github-pat" || rows[1][3] != "deploy.sh" || rows[1][4] != "1" {
		t.Fatalf("csv row: %q", rows[1])
	}
}

func TestWriteAndUseBaseline(t *testing.T) {
	dir, _ := leakyDir(t)
	base := filepath.Join(t.TempDir(), "baseline.json")
	if code, _, _ := runCLI("scan", "--no-git", "--write-baseline", base, dir); code != exitClean {
		t.Fatal("writing a baseline exits 0")
	}
	if code, _, _ := runCLI("scan", "--no-git", "--baseline", base, dir); code != exitClean {
		t.Fatal("known findings are filtered by the baseline")
	}
}

func TestInstallHookAndStaged(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir, _ := leakyDir(t)
	g := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	g("init", "-q")
	if code, _, errs := runCLI("install-hook", dir); code != exitClean {
		t.Fatalf("install-hook: %s", errs)
	}
	hook, err := os.ReadFile(filepath.Join(dir, ".git", "hooks", "pre-commit"))
	if err != nil || !strings.Contains(string(hook), "hushhound staged") {
		t.Fatalf("hook: %v %s", err, hook)
	}
	// installing twice is fine; replacing someone else's hook is not
	if code, _, _ := runCLI("install-hook", dir); code != exitClean {
		t.Fatal("re-installing our own hook should work")
	}
	_ = os.WriteFile(filepath.Join(dir, ".git", "hooks", "pre-commit"), []byte("#!/bin/sh\nmake lint\n"), 0o755)
	if code, _, _ := runCLI("install-hook", dir); code != exitError {
		t.Fatal("must not overwrite a foreign hook")
	}

	if code, _, _ := runCLI("staged", dir); code != exitClean {
		t.Fatal("nothing staged yet")
	}
	g("add", "deploy.sh")
	code, _, errs := runCLI("staged", dir)
	if code != exitFindings || !strings.Contains(errs, "commit blocked") {
		t.Fatalf("staged: %d %s", code, errs)
	}
}

func TestVersionAndRules(t *testing.T) {
	if code, out, _ := runCLI("version"); code != 0 || !strings.HasPrefix(out, "hushhound ") {
		t.Fatal(out)
	}
	if code, out, _ := runCLI("rules"); code != 0 || !strings.Contains(out, "github-pat") || !strings.Contains(out, "dotenv-file") {
		t.Fatal(out)
	}
	if code, _, _ := runCLI("frobnicate"); code != exitError {
		t.Fatal("unknown command")
	}
}

func TestRulesAndInstallHookErrorPaths(t *testing.T) {
	if code, _, errs := runCLI("rules", "--format", "xml"); code != exitError || !strings.Contains(errs, `unknown format "xml"`) {
		t.Fatalf("rules --format xml: exit %d, stderr %q", code, errs)
	}
	if code, _, errs := runCLI("rules", "--nope"); code != exitError || errs == "" {
		t.Fatalf("rules --nope: exit %d, stderr %q", code, errs)
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	if code, _, errs := runCLI("install-hook", t.TempDir()); code != exitError || !strings.Contains(errs, "is not a git repository") {
		t.Fatalf("install-hook outside a repository: exit %d, stderr %q", code, errs)
	}
	dir := t.TempDir()
	if out, err := exec.Command("git", "-C", dir, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	hooks := filepath.Join(dir, ".git", "hooks")
	if err := os.RemoveAll(hooks); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hooks, []byte("not a directory\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI("install-hook", dir); code != exitError || errs == "" {
		t.Fatalf("install-hook with a file at .git/hooks: exit %d, stderr %q", code, errs)
	}
	if got, err := os.ReadFile(hooks); err != nil || string(got) != "not a directory\n" {
		t.Fatalf(".git/hooks file changed: %q, %v", got, err)
	}
}

func TestRulesJSON(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"rules", "--format", "json"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rs []struct {
		ID, Severity, Kind string
		Verifiable         bool
	}
	if err := json.Unmarshal(out.Bytes(), &rs); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	verifiable := 0
	for _, r := range rs {
		kinds[r.Kind]++
		if r.Verifiable {
			verifiable++
		}
	}
	if kinds["content"] < 200 || kinds["file-name"] == 0 || kinds["classifier"] != 1 || verifiable < 20 {
		t.Fatalf("kinds %v, %d verifiable", kinds, verifiable)
	}
}

func TestAWSPairs(t *testing.T) {
	fs := []scan.Finding{
		{RuleID: "aws-access-key-id", File: "a.env", Line: 1, Secret: "AKIA1"},
		{RuleID: "aws-secret-access-key", File: "a.env", Line: 2, Secret: "s1"},
		{RuleID: "aws-secret-access-key", File: "a.env", Line: 90, Secret: "far"},
		{RuleID: "aws-access-key-id", File: "b.env", Line: 1, Secret: "AKIA2"},
	}
	p := awsPairs(fs)
	if len(p) != 2 || p[0].Key != "AKIA1:s1" || p[1] != p[0] {
		t.Fatalf("%+v", p)
	}
}

func TestMissingConfigIsAnError(t *testing.T) {
	dir, _ := leakyDir(t)
	code, _, errOut := runCLI("scan", "--no-git", "--config", filepath.Join(dir, "no-such.json"), dir)
	if code != exitError || !strings.Contains(errOut, "--config") {
		t.Fatalf("a missing --config file: code %d, stderr %q", code, errOut)
	}
	// without --config, a missing default config is fine
	if code, _, _ := runCLI("scan", "--no-git", dir); code != exitFindings {
		t.Fatalf("default config: code %d", code)
	}
}

func TestTooLargeWarning(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".hushhound.json"), []byte(`{"max_file_size": 1024}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), []byte(strings.Repeat("x\n", 1000)), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, errOut := runCLI("scan", "--no-git", dir)
	if !strings.Contains(errOut, "1 file(s) larger than 1 KiB were not scanned") {
		t.Fatalf("stderr %q", errOut)
	}
}

// Flags after the path used to reach git, or nobody.
func TestFlagsAfterThePath(t *testing.T) {
	dir, _ := leakyDir(t)
	for _, args := range [][]string{{"scan", dir, "--format", "json"}, {"staged", dir, "--exit-zero"}, {"history", dir, "--output=x"}} {
		if args[0] != "scan" {
			if out, err := exec.Command("git", "-C", dir, "init", "-q").CombinedOutput(); err != nil {
				t.Skipf("git: %s", out)
			}
		}
		if code, _, errs := runCLI(args...); code != exitError || !strings.Contains(errs, "before the path") {
			t.Errorf("%v: exit %d, %s", args, code, errs)
		}
	}
}

// GitHub reads SARIF paths as URIs and finds files from the job's directory.
func TestPathsForGitHub(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(filepath.Join(sub, "my app"), 0o755); err != nil {
		t.Fatal(err)
	}
	line := []byte("export GH=" + td.ChecksumToken("ghp_", 101) + "\n")
	if err := os.WriteFile(filepath.Join(sub, "my app", "a#1 5%.sh"), line, 0o644); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(old) }()
	for _, target := range []string{"sub", sub} {
		if _, out, _ := runCLI("scan", "--no-git", "--format", "sarif", target); !strings.Contains(out, `"uri": "sub/my%20app/a%231%205%25.sh"`) {
			t.Errorf("sarif, %s:\n%s", target, out)
		}
		if _, out, _ := runCLI("scan", "--no-git", "--format", "github", target); !strings.Contains(out, "file=sub/my app/a#1 5%25.sh,") {
			t.Errorf("github, %s: %s", target, out)
		}
	}
	if _, out, _ := runCLI("scan", "--no-git", "sub"); strings.Contains(out, "sub/my app") {
		t.Errorf("text output keeps paths relative to the scanned directory: %s", out)
	}
}

func TestInstallHookKeepsAddedLines(t *testing.T) {
	dir := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", dir).CombinedOutput(); err != nil {
		t.Skipf("git: %s", out)
	}
	if code, _, errs := runCLI("install-hook", dir); code != exitClean {
		t.Fatal(errs)
	}
	hook := filepath.Join(dir, ".git", "hooks", "pre-commit")
	mine := "#!/bin/sh\n" + hookMarker + "\nhushhound staged || exit 1\nmake lint\n"
	if err := os.WriteFile(hook, []byte(mine), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hook, 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		// its other lines may come from whoever packed the repository, so it is not made to run
		code, _, errs := runCLI("install-hook", dir)
		if info, _ := os.Stat(hook); code != exitError || !strings.Contains(errs, "not executable") || info.Mode()&0o111 != 0 {
			t.Errorf("exit %d, mode %v, %s", code, info.Mode(), errs)
		}
	}
	if err := os.Chmod(hook, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI("install-hook", dir); code != exitClean {
		t.Fatal(errs)
	}
	if got, _ := os.ReadFile(hook); string(got) != mine {
		t.Errorf("the hook was overwritten: %s", got)
	}
}

// Error messages quote the scanned repository's config, which may hold escape sequences.
func TestErrorsFromConfigAreCleaned(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"rules": [{"id": "a", "regex": "\u001b[2K\u001b[8m("}]}`
	if err := os.WriteFile(filepath.Join(dir, ".hushhound.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("scan", "--no-git", dir)
	if code != exitError || strings.Contains(errOut, "\x1b") || !strings.Contains(errOut, `\x1b`) {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

// "No secrets found" must not hide that something was left out on request.
func TestWhatTheConfigSilencedIsSaid(t *testing.T) {
	for cfg, want := range map[string]string{
		`{"allow": {"regexes": ["^ghp_"]}}`: "1 value(s) not reported because of allow.regexes",
		`{"allow": {"paths": ["*.sh"]}}`:    "1 path(s) skipped because of allow.paths",
		`{"disable": ["github-pat"]}`:       "1 rule(s) switched off",
	} {
		dir, _ := leakyDir(t)
		if err := os.WriteFile(filepath.Join(dir, ".hushhound.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, errs := runCLI("scan", "--no-git", dir); !strings.Contains(errs, want) {
			t.Errorf("%s: stderr %q", cfg, errs)
		}
	}
	dir := t.TempDir()
	line := "export GH=" + td.ChecksumToken("ghp_", 102) + " # hushhound:allow\n"
	if err := os.WriteFile(filepath.Join(dir, "a.sh"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI("scan", "--no-git", dir); code != exitClean || !strings.Contains(errs, "1 line(s) not scanned because of a hushhound:allow") {
		t.Errorf("exit %d, stderr %q", code, errs)
	}
}

// A scanned repository can bring a config along. Its rules apply, but it must not get to say where
// secrets are sent.
func TestOnlyAChosenConfigSendsKeys(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// nothing listens on port 1, so a check that runs ends as "unknown"
	cfg := write(".hushhound.json", `{"disable": ["ml-secret"], "rules": [{"id": "corp", "regex": "corp_[a-z0-9]+", "when": "len(secret) > 8 && !starts_with(line, \"#\")",
		"verify": {"url": "https://127.0.0.1:1/{secret}", "live": "status == 200"}}]}`)
	write("a.txt", "x corp_abc123\n# corp_abc456\ny corp_abc\n")
	_, out, errs := runCLI("scan", "--no-git", "--verify", "--format", "json", dir)
	if strings.Count(out, `"rule": "corp"`) != 1 || !strings.Contains(out, `"line": 1`) {
		t.Errorf("the condition was not applied:\n%s", out)
	}
	if strings.Contains(out, "verification") || !strings.Contains(errs, "were not used") {
		t.Errorf("the repository's own config was asked where to send a key:\n%s%s", out, errs)
	}
	_, out, errs = runCLI("scan", "--no-git", "--verify", "--config", cfg, "--format", "json", dir)
	if !strings.Contains(out, `"verification": "unknown"`) || !strings.Contains(out, `"verified_by": "127.0.0.1:1"`) || strings.Contains(errs, "were not used") {
		t.Errorf("a config named on the command line was not used:\n%s%s", out, errs)
	}
	if _, out, _ = runCLI("scan", "--no-git", "--config", cfg, "--format", "json", dir); strings.Contains(out, "verification") {
		t.Errorf("a key was checked without --verify:\n%s", out)
	}
}

// A baseline says a finding is known and accepted, so its key is not sent to its provider
// to be checked; writing a baseline reports nothing, so nothing is checked then either.
func TestVerifySkipsBaselineFindings(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.json")
	put(t, `{"disable": ["ml-secret"], "rules": [{"id": "corp", "regex": "corp_[a-z0-9]+",
		"verify": {"url": "https://127.0.0.1:1/{secret}", "live": "status == 200"}}]}`, dir, "cfg.json")
	put(t, "x corp_abc123\n", dir, "a.txt")
	baseline := filepath.Join(dir, "baseline.json")
	if code, _, errs := runCLI("scan", "--no-git", "--config", cfg, "--write-baseline", baseline, dir); code != exitClean {
		t.Fatalf("write-baseline: exit %d, stderr %q", code, errs)
	}
	if code, _, errs := runCLI("scan", "--no-git", "--verify", "--config", cfg, "--write-baseline", baseline, dir); code != exitClean || strings.Contains(errs, "checked") {
		t.Errorf("writing a baseline checked a key: exit %d, stderr %q", code, errs)
	}
	if code, out, errs := runCLI("scan", "--no-git", "--verify", "--config", cfg, "--baseline", baseline, dir); code != exitClean || strings.Contains(errs, "checked") {
		t.Errorf("a baselined key was checked: exit %d, stdout %q, stderr %q", code, out, errs)
	}
}
