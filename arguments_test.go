package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHelpIsNotAnError(t *testing.T) {
	for _, args := range [][]string{{"scan", "-h"}, {"rules", "-h"}, {"rules", "--help"}, {"install-hook", "-h"}, {"install-hook", "--help"}} {
		code, out, errs := runCLI(args...)
		if code != exitClean || !strings.Contains(out+errs, "Usage") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
}

// An argument that is ignored was meant to do something.
func TestExtraArgumentsAreErrors(t *testing.T) {
	first, second := gitRepo(t), gitRepo(t)
	for _, args := range [][]string{
		{"install-hook", first, second}, {"install-hook", first, "--force"}, {"install-hook", "--force", first},
		{"rules", "json"}, {"rules", "--format", "json", "generic-secret"},
	} {
		code, out, errs := runCLI(args...)
		if code != exitError || out != "" || errs == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
	for _, dir := range []string{first, second} {
		if _, err := os.Lstat(filepath.Join(dir, ".git", "hooks", "pre-commit")); err == nil {
			t.Error("a hook was installed all the same")
		}
	}
	if code, _, errs := runCLI("install-hook", first); code != exitClean {
		t.Errorf("one repository: exit %d, stderr %q", code, errs)
	}
}
