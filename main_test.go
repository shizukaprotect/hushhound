package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/scan"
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

func TestCSV(t *testing.T) {
	wantHeader := []string{"rule", "severity", "file", "line", "column", "fingerprint", "secret"}
	dir, tok := leakyDir(t)
	code, out, _ := runCLI("scan", "--no-git", "--format", "csv", dir)
	if code != exitFindings {
		t.Fatalf("exit %d, want %d", code, exitFindings)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("csv: %v\n%s", err, out)
	}
	if len(rows) != 2 || strings.Join(rows[0], ",") != strings.Join(wantHeader, ",") {
		t.Fatalf("csv header and rows: %v", rows)
	}
	row := rows[1]
	if row[0] != "github-pat" || row[1] != "high" || row[2] != "deploy.sh" ||
		row[3] != "1" || row[4] != "11" || len(row[5]) != 24 ||
		!strings.HasPrefix(row[6], tok[:4]+"******") || strings.Contains(out, tok) {
		t.Fatalf("csv row: %v", row)
	}

	_, out, _ = runCLI("scan", "--no-git", "--format", "csv", "--no-redact", dir)
	rows, err = csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][6] != tok {
		t.Fatalf("csv --no-redact: %v %v", err, rows)
	}

	_, out, _ = runCLI("scan", "--no-git", "--format", "csv", t.TempDir())
	if out != strings.Join(wantHeader, ",")+"\n" {
		t.Fatalf("csv with no findings: %q", out)
	}

	// A comma in a file name must stay in its cell, not split a column.
	commaDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(commaDir, "a,b.sh"), []byte("export GH="+tok+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, out, _ = runCLI("scan", "--no-git", "--format", "csv", commaDir)
	rows, err = csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][2] != "a,b.sh" || strings.Contains(out, tok) {
		t.Fatalf("csv quoting: %v %v\n%s", err, rows, out)
	}

	if code, out, _ := runCLI("help"); code != exitClean || !strings.Contains(out, "csv") {
		t.Fatalf("help must list csv: %d %s", code, out)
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
