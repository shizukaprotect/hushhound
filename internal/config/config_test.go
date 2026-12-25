package config_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/config"
	"github.com/shizukaprotect/hushhound/internal/rules"
)

func load(t *testing.T, text string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), config.FileName)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	if err == nil {
		_, _, err = c.Rules()
	}
	return err
}

// A mistake in the config must not quietly change what is scanned or reported.
func TestMistakesAreErrors(t *testing.T) {
	for _, text := range []string{
		`{"disable": ["aws-acess-key-id"]}`,
		`{"rules": [{"id": "a", "regex": "zz", "severity": "hihg"}]}`,
		`{"rules": [{"id": "a", "regex": "z*"}]}`,
		`{"rules": [{"id": "github-pat", "regex": "zz"}]}`,
		`{"rules": [{"id": "a", "regex": "zz"}, {"id": "a", "regex": "yy"}]}`,
		`{"max_file_size": -5}`,
		`{"allow": {"regexes": [""]}}`,
		`{"allow": {"regexes": [".*"]}}`,
		`{"allow": {"paths": [""]}}`,
		`{"disable": []} {"disable": ["jwt"]}`,
		// patterns that leave nothing to scan
		`{"allow": {"paths": ["**"]}}`, `{"allow": {"paths": ["*"]}}`, `{"allow": {"paths": ["**/*"]}}`,
		`{"allow": {"paths": ["/**"]}}`, `{"allow": {"paths": ["/**/*"]}}`,
		// patterns that silence every value
		`{"allow": {"regexes": ["."]}}`, `{"allow": {"regexes": [".+"]}}`, `{"allow": {"regexes": [".{8,}"]}}`, `{"allow": {"regexes": ["(?i)[a-z0-9]"]}}`,
		// ids end up in every report, Markdown included
		"{\"rules\": [{\"id\": \"x`](https://evil.example)\", \"regex\": \"zz\"}]}",
		`{"rules": [{"id": "a b", "regex": "zz"}]}`, `{"rules": [{"id": "", "regex": "zz"}]}`,
	} {
		if load(t, text) == nil {
			t.Errorf("%s: no error", text)
		}
	}
	for _, text := range []string{
		`{}`, `{"disable": ["jwt", "ml-secret", "dotenv-file", "a"], "rules": [{"id": "a", "regex": "zz", "severity": "HIGH"}]}` + "\n",
		"\ufeff" + `{"disable": ["jwt"], "allow": {"paths": ["docs/", "**/x"], "regexes": ["^sk_test_"]}}`,
		`{"allow": {"paths": ["*.md", "docs/**", "**/testdata/"]}, "rules": [{"id": "corp.api-key_v2", "regex": "zz"}]}`,
	} {
		if err := load(t, text); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestDisablingEveryRuleIsAnError(t *testing.T) {
	ids := []string{"ml-secret"}
	for _, r := range rules.Builtin() {
		ids = append(ids, r.ID)
	}
	list, _ := json.Marshal(ids)
	if load(t, `{"disable": `+string(list)+`}`) == nil {
		t.Error("nothing is left to look for, and no error")
	}
	if err := load(t, `{"disable": `+string(list)+`, "rules": [{"id": "corp", "regex": "corp_[a-z]+"}]}`); err != nil {
		t.Errorf("a custom rule is left: %v", err)
	}
}
