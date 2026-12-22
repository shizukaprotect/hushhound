package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/config"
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
