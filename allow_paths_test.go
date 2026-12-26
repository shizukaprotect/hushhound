package main

import (
	"strings"
	"testing"
)

// In a .gitignore, !docs/a.sh would bring the file back; here it stays skipped, which must be said.
func TestNegatedPathIsSaid(t *testing.T) {
	for cfg, want := range map[string]bool{
		`{"allow": {"paths": ["docs/", "!docs/a.sh"]}}`: true,
		`{"allow": {"paths": ["docs/", "a!b.sh"]}}`:     false,
	} {
		dir := gitRepo(t)
		put(t, tokenLine(120), dir, "docs", "a.sh")
		put(t, cfg, dir, ".hushhound.json")
		commitAll(t, dir)
		for _, cmd := range []string{"scan", "history"} {
			code, _, errs := runCLI(cmd, dir)
			if code != exitClean || strings.Contains(errs, "warning: allow.paths") != want {
				t.Errorf("%s with %s: exit %d, stderr %q", cmd, cfg, code, errs)
			}
		}
		if _, _, errs := runCLI("staged", dir); errs != "" { // it runs on every commit
			t.Errorf("staged: stderr %q", errs)
		}
	}
}
