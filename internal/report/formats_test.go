package report_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/report"
	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
)

// sample holds one finding of each kind a report has to show: a token with a location, a file
// name rule with none, one from history, one verified, one repeated in its file, and file names
// that are hard to quote.
func sample() []scan.Finding {
	return []scan.Finding{
		{RuleID: "github-pat", Description: "GitHub personal access token (classic)", Severity: rules.High,
			File: "my app/a#1 5%.sh", Line: 3, Column: 7, Secret: "ghp_****** (40 chars)", Fingerprint: "f1",
			Verification: "live", VerifiedBy: "api.github.com"},
		{RuleID: "dotenv-file", Description: ".env file", Severity: rules.Medium, File: "c:x/.env", Fingerprint: "f2"},
		{RuleID: "url-credentials", Description: "Password in a connection URL", Severity: rules.Low,
			File: "=cmd|calc.py", Line: 1, Column: 1, Secret: "******", Fingerprint: "f3", InTest: true,
			Commit: "0123456789abcdef0123456789abcdef01234567", Author: "Ada", Date: "2026-01-02T03:04:05Z",
			Verification: "rejected", VerifiedBy: "db"},
		{RuleID: "github-pat", Description: "GitHub personal access token (classic)", Severity: rules.High,
			File: "b.py", Line: 2, Column: 1, Secret: "ghp_****** (40 chars)", Fingerprint: "f4",
			Occurrences: 12, Lines: []int{2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24},
			Verification: "unknown", VerifiedBy: "network error"},
	}
}

func TestSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := report.SARIF(&b, sample(), report.Options{Version: "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			ColumnKind string `json:"columnKind"`
			Tool       struct {
				Driver struct {
					Version string `json:"version"`
					Rules   []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string                `json:"ruleId"`
				Level     string                `json:"level"`
				Message   struct{ Text string } `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
						Region           *struct {
							StartLine   int `json:"startLine"`
							StartColumn int `json:"startColumn"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("version %q, %d runs", log.Version, len(log.Runs))
	}
	run := log.Runs[0]
	if run.ColumnKind != "unicodeCodePoints" || run.Tool.Driver.Version != "1.2.3" {
		t.Errorf("columnKind %q, version %q", run.ColumnKind, run.Tool.Driver.Version)
	}
	if len(run.Tool.Driver.Rules) != 3 {
		t.Errorf("%d rules, want each rule once (3)", len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 4 {
		t.Fatalf("%d results", len(run.Results))
	}
	want := []struct{ level, uri string }{
		{"error", "my%20app/a%231%205%25.sh"}, {"warning", "c%3Ax/.env"}, {"note", "=cmd%7Ccalc.py"}, {"error", "b.py"},
	}
	for i, r := range run.Results {
		loc := r.Locations[0].PhysicalLocation
		if r.Level != want[i].level || loc.ArtifactLocation.URI != want[i].uri {
			t.Errorf("result %d: level %q uri %q, want %q %q", i, r.Level, loc.ArtifactLocation.URI, want[i].level, want[i].uri)
		}
		if r.PartialFingerprints["hushhound/v3"] == "" {
			t.Errorf("result %d: no partial fingerprint", i)
		}
	}
	if run.Results[1].Locations[0].PhysicalLocation.Region != nil {
		t.Error("a finding on a file name has no region")
	}
	if r := run.Results[0].Locations[0].PhysicalLocation.Region; r == nil || r.StartLine != 3 || r.StartColumn != 7 {
		t.Errorf("region %+v", r)
	}
	if !strings.Contains(run.Results[2].Message.Text, "0123456789abcdef") {
		t.Errorf("message does not name the commit: %q", run.Results[2].Message.Text)
	}
}

// GitHub takes an alert's severity from its rule, so a first finding in a test file must not make
// the rule, and with it a live key, look harmless.
func TestSARIFRuleIsAsSevereAsItsWorstFinding(t *testing.T) {
	finding := func(rule string, s rules.Severity) scan.Finding {
		return scan.Finding{RuleID: rule, Severity: s, File: "a.py", Line: 1, Column: 1, Fingerprint: "f"}
	}
	var b bytes.Buffer
	if err := report.SARIF(&b, []scan.Finding{
		finding("a", rules.Low), finding("a", rules.High), finding("a", rules.Medium),
		finding("b", rules.Medium), finding("b", rules.Low), finding("c", rules.Low),
	}, report.Options{}); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID                   string                 `json:"id"`
						DefaultConfiguration struct{ Level string } `json:"defaultConfiguration"`
						Properties           map[string]string      `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				Level string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{"a": {"error", "8.0"}, "b": {"warning", "5.0"}, "c": {"note", "2.0"}}
	got := log.Runs[0].Tool.Driver.Rules
	if len(got) != len(want) {
		t.Fatalf("%d rules, want %d", len(got), len(want))
	}
	for _, r := range got {
		if w := want[r.ID]; r.DefaultConfiguration.Level != w[0] || r.Properties["security-severity"] != w[1] {
			t.Errorf("rule %s: %s %s, want %v", r.ID, r.DefaultConfiguration.Level, r.Properties["security-severity"], w)
		}
	}
	for i, level := range []string{"note", "error", "warning", "warning", "note", "note"} {
		if log.Runs[0].Results[i].Level != level {
			t.Errorf("result %d: level %s, want %s", i, log.Runs[0].Results[i].Level, level)
		}
	}
}

// Every finding is one workflow command, whatever its file name holds: a line break in a name
// must not start a second command.
func TestGitHubAnnotations(t *testing.T) {
	fs := sample()
	fs = append(fs, scan.Finding{RuleID: "x", Description: "two\nlines", Severity: rules.High,
		File: "evil\n::add-mask::x,y:z.py", Line: 1, Column: 1})
	var b bytes.Buffer
	if err := report.GitHub(&b, fs); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != len(fs) {
		t.Fatalf("%d lines for %d findings:\n%s", len(lines), len(fs), b.String())
	}
	for i, prefix := range []string{"::error file=my app/a#1 5%25.sh,line=3,col=7,", "::warning file=c%3Ax/.env,title=",
		"::notice file=", "::error file=b.py,", "::error file=evil\\x0a%3A%3Aadd-mask%3A%3Ax%2Cy%3Az.py,"} {
		if !strings.HasPrefix(lines[i], prefix) {
			t.Errorf("line %d: %q, want prefix %q", i, lines[i], prefix)
		}
	}
	if !strings.Contains(lines[0], "LIVE: api.github.com") || !strings.Contains(lines[4], `two\x0alines`) {
		t.Errorf("messages: %q / %q", lines[0], lines[4])
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := report.JSON(&b, nil); err != nil || strings.TrimSpace(b.String()) != "[]" {
		t.Errorf("no findings: %q %v", b.String(), err)
	}
	b.Reset()
	if err := report.JSON(&b, sample()); err != nil {
		t.Fatal(err)
	}
	var back []map[string]any
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || len(back) != 4 {
		t.Fatalf("%d findings, %v", len(back), err)
	}
	if back[0]["file"] != "my app/a#1 5%.sh" || back[0]["secret"] != "ghp_****** (40 chars)" || back[3]["occurrences"] != 12.0 {
		t.Errorf("round trip: %v", back[0])
	}
}

func TestCSV(t *testing.T) {
	var b bytes.Buffer
	if err := report.CSV(&b, sample()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil || len(rows) != 5 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	if rows[3][3] != "'=cmd|calc.py" {
		t.Errorf("a file name starting with = must not become a formula: %q", rows[3][3])
	}
	if rows[3][9] != "true" || rows[3][13] == "" || rows[4][6] != "2 4 6 8 10 12 14 16 18 20 22 24" {
		t.Errorf("columns: %q", rows[3])
	}
}

func TestTextDetails(t *testing.T) {
	var plain, colored bytes.Buffer
	if err := report.Text(&plain, sample(), report.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := report.Text(&colored, sample(), report.Options{Color: true}); err != nil {
		t.Fatal(err)
	}
	out := plain.String()
	for _, want := range []string{
		"HIGH my app/a#1 5%.sh:3:7  GitHub personal access token (classic)",
		"MEDIUM c:x/.env  .env file",
		"Password in a connection URL (in a test file)",
		"verified:    LIVE: api.github.com accepted this key; revoke it now",
		"verified:    rejected by db",
		"verified:    could not check (network error)",
		"commit:      0123456789abcdef0123456789abcdef01234567 (Ada, 2026-01-02T03:04:05Z)",
		"occurrences: 12 in this file, lines 2, 4, 6, 8, 10, 12, 14, 16, 18, 20 and 2 more",
		"4 finding(s): 2 high, 1 medium, 1 low",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") || !strings.Contains(colored.String(), "\x1b[1;31mHIGH\x1b[0m") {
		t.Error("color only when asked for")
	}
	plain.Reset()
	if err := report.Text(&plain, nil, report.Options{}); err != nil || plain.String() != "No secrets found.\n" {
		t.Errorf("no findings: %q", plain.String())
	}
}

// A custom rule's description and id come from the scanned repository's .hushhound.json. In the
// step summary of a pull request from a fork they must not become links, images or HTML.
func TestMarkdownShowsRepositoryTextAsText(t *testing.T) {
	fs := []scan.Finding{{RuleID: "x`](https://evil.example)", Severity: rules.Medium, File: "a|b`c.py", Line: 1,
		Description: "Rotate: [reset](https://evil.example/login) ![t](https://evil.example/t.png) <img src=x> <b>hi</b> https://evil.example www.evil.example *bold*",
		Secret:      "******"}}
	var b bytes.Buffer
	if err := report.Markdown(&b, fs); err != nil {
		t.Fatal(err)
	}
	row := strings.Split(strings.TrimSpace(b.String()), "\n")
	last := row[len(row)-1]
	// inside a code span nothing is a link; outside one, nothing may be
	outside := regexp.MustCompile("`[^`]*`").ReplaceAllString(last, "")
	for _, bad := range []string{"](https://", "![", "<img", "<b>", "https://evil", "www.evil", "*bold*", "a|b"} {
		if strings.Contains(outside, bad) {
			t.Errorf("%q survived in %s", bad, last)
		}
	}
	// the code spans hold, so the row still has its six cell borders
	if n := strings.Count(last, "|") - strings.Count(last, `\|`); n != 6 {
		t.Errorf("%d cell borders in %s", n, last)
	}
	b.Reset()
	if err := report.Markdown(&b, []scan.Finding{{RuleID: "x", Severity: rules.Low, File: `a\|[x](b).py`}}); err != nil || strings.Contains(b.String(), `\\|`) {
		t.Errorf("a backslash in a file name undoes the escape of the pipe after it: %q", b.String())
	}
	b.Reset()
	if err := report.Markdown(&b, nil); err != nil || !strings.Contains(b.String(), "no secrets found") {
		t.Errorf("no findings: %q", b.String())
	}
}
