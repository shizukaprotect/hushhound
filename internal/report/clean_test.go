package report_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/report"
	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"src/şifre dosyası 日本.py": "src/şifre dosyası 日本.py",
		"a\x1b[2K\x1b[8m.py":      `a\x1b[2K\x1b[8m.py`,
		"a\r\nb\t":                `a\x0d\x0ab\x09`,
		"a\u202eyp.exe":           `a\u202eyp.exe`,
		"a\u009b8m":               `a\u009b8m`,
		"a\xffb":                  `a\xffb`,
		"a##[stop-commands]b":     `a#\x23[stop-commands]b`,
		"a\u2028b\u3164":          `a\u2028b\u3164`,
	} {
		if got := report.Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

// A repository chooses its file and author names; neither may reach the terminal raw.
func TestTextHasNoEscapeSequencesFromTheRepository(t *testing.T) {
	fs := []scan.Finding{{RuleID: "x", Description: "d\x1b[8m", Severity: rules.High, File: "a\x1b[8m.py", Line: 1, Column: 1,
		Secret: "\x1b[8m**", Commit: "abc", Author: "m\x1b[2K", Date: "2026"}}
	for name, write := range map[string]func(*bytes.Buffer) error{
		"text":     func(b *bytes.Buffer) error { return report.Text(b, fs, report.Options{}) },
		"markdown": func(b *bytes.Buffer) error { return report.Markdown(b, fs) },
		"github":   func(b *bytes.Buffer) error { return report.GitHub(b, fs) },
		"csv":      func(b *bytes.Buffer) error { return report.CSV(b, fs) },
	} {
		var b bytes.Buffer
		if err := write(&b); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "\x1b") {
			t.Errorf("%s: %q", name, b.String())
		}
	}
}
