// Package report writes findings as text, JSON or SARIF 2.1.0 (for GitHub code scanning).
// Secrets are always redacted before they reach any of these unless the caller opts out.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
)

// Options for writing a report.
type Options struct {
	Color   bool
	Version string
}

// Text writes one block per finding and a summary line.
func Text(w io.Writer, findings []scan.Finding, o Options) error {
	paint := func(code, s string) string {
		if !o.Color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	sevColor := map[rules.Severity]string{rules.High: "1;31", rules.Medium: "1;33", rules.Low: "1;36"}
	for _, f := range findings {
		loc := Clean(f.File)
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d:%d", loc, f.Line, f.Column)
		}
		desc := Clean(f.Description)
		if f.InTest {
			desc += " (in a test file)"
		}
		fmt.Fprintf(w, "%s %s  %s\n", paint(sevColor[f.Severity], strings.ToUpper(string(f.Severity))), paint("1", loc), desc)
		if f.Secret != "" {
			fmt.Fprintf(w, "    secret:      %s\n", Clean(f.Secret))
		}
		fmt.Fprintf(w, "    rule:        %s\n", Clean(f.RuleID))
		if f.Verification != "" {
			fmt.Fprintf(w, "    verified:    %s\n", verification(f))
		}
		if f.Occurrences > 1 {
			fmt.Fprintf(w, "    occurrences: %d in this file, lines %s\n", f.Occurrences, lineList(f.Lines))
		}
		if f.Commit != "" {
			fmt.Fprintf(w, "    commit:      %s (%s, %s)\n", f.Commit, Clean(f.Author), Clean(f.Date))
		}
		fmt.Fprintf(w, "    fingerprint: %s\n\n", f.Fingerprint)
	}
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, paint("1;32", "No secrets found."))
		return err
	}
	counts := map[rules.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	_, err := fmt.Fprintf(w, "%d finding(s): %d high, %d medium, %d low\n",
		len(findings), counts[rules.High], counts[rules.Medium], counts[rules.Low])
	return err
}

// JSON writes the findings as an array.
func JSON(w io.Writer, findings []scan.Finding) error {
	if findings == nil {
		findings = []scan.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

// CSV writes one row per finding, for spreadsheets. The secret column holds what every other
// format holds: the redacted value unless --no-redact was given.
func CSV(w io.Writer, findings []scan.Finding) error {
	cw := csv.NewWriter(w)
	header := []string{"severity", "rule", "description", "file", "line", "column", "lines", "secret", "fingerprint", "in_test", "confidence", "encoding", "verification", "commit", "author", "date"}
	if err := cw.Write(header); err != nil {
		return err
	}
	num := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	for _, f := range findings {
		var lines []string
		for _, l := range f.Lines {
			lines = append(lines, strconv.Itoa(l))
		}
		conf := ""
		if f.Confidence > 0 {
			conf = strconv.FormatFloat(f.Confidence, 'f', 2, 64)
		}
		inTest := ""
		if f.InTest {
			inTest = "true"
		}
		row := []string{string(f.Severity), f.RuleID, Clean(f.Description), Clean(f.File), num(f.Line), num(f.Column),
			strings.Join(lines, " "), Clean(f.Secret), f.Fingerprint, inTest, conf, f.Encoding, f.Verification,
			f.Commit, Clean(f.Author), f.Date}
		for i := range row {
			row[i] = cellSafe(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// cellSafe stops a spreadsheet from running a value as a formula: a file name or secret that
// starts with = + - @ or a tab gets a leading apostrophe (OWASP's advice for CSV injection).
func cellSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// SARIF 2.1.0, the subset GitHub code scanning reads.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}
type sarifRun struct {
	Tool sarifTool `json:"tool"`
	// ColumnKind says how startColumn counts; the default would be UTF-16 units
	ColumnKind string        `json:"columnKind"`
	Results    []sarifResult `json:"results"`
}
type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}
type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}
type sarifRule struct {
	ID               string            `json:"id"`
	ShortDescription sarifText         `json:"shortDescription"`
	DefaultConfig    sarifConfig       `json:"defaultConfiguration"`
	Properties       map[string]string `json:"properties"`
}
type sarifConfig struct {
	Level string `json:"level"`
}
type sarifText struct {
	Text string `json:"text"`
}
type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}
type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}
type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}
type sarifArtifact struct {
	URI string `json:"uri"`
}
type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

func level(s rules.Severity) string {
	switch s {
	case rules.High:
		return "error"
	case rules.Medium:
		return "warning"
	}
	return "note"
}

// fileURI writes a path as a relative URI: "my app/a#1.py" would otherwise be read as the file
// "my app/a".
func fileURI(path string) string {
	parts := strings.Split(path, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	// a colon in the first part would make it a scheme
	parts[0] = strings.ReplaceAll(parts[0], ":", "%3A")
	return strings.Join(parts, "/")
}

// SARIF writes a SARIF 2.1.0 log.
func SARIF(w io.Writer, findings []scan.Finding, o Options) error {
	// a rule is as severe as its most severe finding: GitHub shows every alert with the rule's
	// severity, and the first finding may be one in a test file
	worst := map[string]rules.Severity{}
	for _, f := range findings {
		if s, ok := worst[f.RuleID]; !ok || f.Severity.Rank() > s.Rank() {
			worst[f.RuleID] = f.Severity
		}
	}
	ruleSeen := map[string]bool{}
	var srules []sarifRule
	results := []sarifResult{}
	for _, f := range findings {
		if !ruleSeen[f.RuleID] {
			ruleSeen[f.RuleID] = true
			srules = append(srules, sarifRule{
				ID: f.RuleID, ShortDescription: sarifText{f.Description},
				DefaultConfig: sarifConfig{level(worst[f.RuleID])},
				Properties:    map[string]string{"security-severity": map[rules.Severity]string{rules.High: "8.0", rules.Medium: "5.0", rules.Low: "2.0"}[worst[f.RuleID]]},
			})
		}
		msg := f.Description
		if f.Secret != "" {
			msg += ": " + f.Secret
		}
		if f.Commit != "" {
			msg += " (added in commit " + f.Commit + ")"
		}
		loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: fileURI(f.File)}}}
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line, StartColumn: f.Column}
		}
		results = append(results, sarifResult{
			RuleID: f.RuleID, Level: level(f.Severity), Message: sarifText{msg},
			Locations: []sarifLocation{loc}, PartialFingerprints: map[string]string{"hushhound/v3": f.Fingerprint},
		})
	}
	sort.Slice(srules, func(i, j int) bool { return srules[i].ID < srules[j].ID })
	if srules == nil {
		srules = []sarifRule{}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:       sarifTool{Driver: sarifDriver{Name: "hushhound", Version: o.Version, InformationURI: "https://github.com/shizukaprotect/hushhound", Rules: srules}},
			ColumnKind: "unicodeCodePoints",
			Results:    results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

// GitHub writes workflow commands, so each finding becomes an annotation on its file and line
// in the Actions log and the pull request.
func GitHub(w io.Writer, findings []scan.Finding) error {
	esc := func(s string) string {
		return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
	}
	escMsg := func(s string) string {
		return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
	}
	for _, f := range findings {
		cmd := map[rules.Severity]string{rules.High: "error", rules.Medium: "warning", rules.Low: "notice"}[f.Severity]
		props := "file=" + esc(Clean(f.File))
		if f.Line > 0 {
			props += fmt.Sprintf(",line=%d,col=%d", f.Line, f.Column)
		}
		props += ",title=" + esc("hushhound: "+f.RuleID)
		msg := Clean(f.Description)
		if f.Secret != "" {
			msg += " (" + Clean(f.Secret) + ")"
		}
		if f.Commit != "" {
			msg += " added in " + f.Commit
		}
		if f.Verification != "" {
			msg += "; " + verification(f)
		}
		if _, err := fmt.Fprintf(w, "::%s %s::%s\n", cmd, props, escMsg(msg)); err != nil {
			return err
		}
	}
	return nil
}

// Markdown writes a summary table, for $GITHUB_STEP_SUMMARY or a pull request comment.
func Markdown(w io.Writer, findings []scan.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "### hushhound: no secrets found :white_check_mark:")
		return err
	}
	counts := map[rules.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	cell := codeText
	fmt.Fprintf(w, "### hushhound: %d finding(s)\n\n**%d high, %d medium, %d low.** Rotate a leaked secret at its provider first: deleting it from the code does not remove it from git history.\n\n",
		len(findings), counts[rules.High], counts[rules.Medium], counts[rules.Low])
	fmt.Fprintln(w, "| Severity | Location | Finding | Secret | Commit |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- |")
	for _, f := range findings {
		loc := Clean(f.File)
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		commit := ""
		if len(f.Commit) >= 7 {
			commit = "`" + f.Commit[:7] + "`"
		}
		secret := ""
		if f.Secret != "" {
			secret = "`" + cell(Clean(f.Secret)) + "`"
		}
		desc := Clean(f.Description)
		if f.Verification != "" {
			desc += ", " + verification(f)
		}
		if _, err := fmt.Fprintf(w, "| %s | `%s` | %s (`%s`) | %s | %s |\n",
			strings.ToUpper(string(f.Severity)), cell(loc), markdownText(desc), cell(f.RuleID), secret, commit); err != nil {
			return err
		}
	}
	return nil
}

// lineList prints up to ten line numbers, then how many more.
func lineList(lines []int) string {
	var b strings.Builder
	for i, n := range lines {
		if i == 10 {
			fmt.Fprintf(&b, " and %d more", len(lines)-10)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprint(&b, n)
	}
	return b.String()
}

// verification describes a --verify result for people.
func verification(f scan.Finding) string {
	switch f.Verification {
	case "live":
		return "LIVE: " + f.VerifiedBy + " accepted this key; revoke it now"
	case "rejected":
		return "rejected by " + f.VerifiedBy + " (revoked, expired, or valid only on another server)"
	}
	return "could not check (" + f.VerifiedBy + ")"
}

// codeText makes text safe inside a Markdown code span in a table cell: it cannot end the span,
// the cell or the line. A backslash before a pipe would undo the pipe's own escape, so there the
// pipe becomes a broken bar.
func codeText(s string) string {
	return strings.NewReplacer("\\|", "\\\u00a6", "|", "\\|", "\n", " ", "\r", " ", "`", "'").Replace(s)
}

// markdownText makes text from a scanned repository plain in Markdown: a custom rule's
// description comes from the repository's own .hushhound.json, and the step summary of a pull
// request from a fork must not show its links, images or HTML.
var markdownText = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;",
	"\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]",
	"!", "\\!", "|", "\\|", "~", "\\~", "#", "\\#",
	// GitHub turns bare addresses into links
	"://", ":\\/\\/", "www.", "www\\.",
	"\n", " ", "\r", " ",
).Replace
