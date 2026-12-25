package scan_test

import (
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

// A key that was in a test first is still a finding of full severity where it is in use.
func TestHistorySeverityIsNotThatOfTheTestFile(t *testing.T) {
	line := func(seed int64) string {
		return "k = \"" + td.J("glc", "bt-", td.Rand(seed, 20, td.Alnum)) + "\"\n"
	}
	for name, files := range map[string][]string{
		"test first": {"tests/a.py", "src/a.py", "src/b.py", "tests/b.py"},
		"test last":  {"src/a.py", "src/b.py", "tests/a.py"},
	} {
		dir := newRepo(t)
		for _, f := range files {
			write(t, dir, f, line(1100))
			commit(t, dir, "add "+f)
		}
		fs, err := scanner(t, nil).ScanHistory(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) != 1 || fs[0].Severity != rules.High || fs[0].InTest || fs[0].File != "src/a.py" {
			t.Errorf("%s: want one high finding in src/a.py, got %+v", name, fs)
		}
	}

	dir := newRepo(t)
	for _, f := range []string{"tests/a.py", "tests/b.py"} {
		write(t, dir, f, line(1101))
		commit(t, dir, "add "+f)
	}
	fs, err := scanner(t, nil).ScanHistory(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Severity != rules.Low || !fs[0].InTest || fs[0].File != "tests/a.py" {
		t.Errorf("only in tests: want one low finding at the oldest commit, got %+v", fs)
	}
}

func TestCommentDoesNotLowerARepeatedValue(t *testing.T) {
	s := scanner(t, nil)
	s.MLAll = true
	line := "password = \"" + td.J("Kw7", "vulkan", "9Qz") + "\"\n"
	dir := t.TempDir()
	write(t, dir, "a.py", "# "+line+line)
	fs, errs := s.ScanDir(dir, false)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(fs) != 1 || fs[0].RuleID != scan.MLRuleID || fs[0].Severity != rules.Medium || fs[0].Line != 1 || fs[0].Occurrences != 2 {
		t.Errorf("want one medium finding with two lines, got %+v", fs)
	}
}
