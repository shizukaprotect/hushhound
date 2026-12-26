// Package config reads .hushhound.json: rules to turn off, paths and values to allow, and
// custom rules.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/shizukaprotect/hushhound/internal/rules"
)

// FileName is the config file hushhound looks for in the scanned directory.
const FileName = ".hushhound.json"

// classifierID is what turns the classifier off in "disable" (scan.MLRuleID).
const classifierID = "ml-secret"

// CustomRule is a rule written in the config file.
type CustomRule struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	Regex       string   `json:"regex"`
	Keywords    []string `json:"keywords"`
	Group       int      `json:"group"`
	Entropy     bool     `json:"entropy"`
}

// Config is the parsed .hushhound.json.
type Config struct {
	// Disable lists rule IDs to turn off.
	Disable []string `json:"disable"`
	Allow   struct {
		// Paths are globs ("docs/**", "**/*_test.go") whose files are not scanned.
		Paths []string `json:"paths"`
		// Regexes: a finding whose secret matches one of these is dropped.
		Regexes []string `json:"regexes"`
	} `json:"allow"`
	Custom      []CustomRule `json:"rules"`
	MaxFileSize int64        `json:"max_file_size"`

	allowPaths []*regexp.Regexp
	allowRes   []*regexp.Regexp
}

// maxConfigSize is far more than a config needs. Without a limit, a config that is a link to
// /dev/zero would fill the memory.
const maxConfigSize = 1 << 20

// LoadRepo reads the config a scanned directory brings along, if it has one. It must be a file
// of its own: a repository can hold a symbolic link, which could point anywhere on the machine.
func LoadRepo(path string) (*Config, error) {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file; if you trust it, name it with --config", path)
	}
	return Load(path)
}

// Load reads the file at path. A missing file gives an empty config and no error.
func Load(path string) (*Config, error) {
	c := &Config{}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, c.compile()
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigSize {
		return nil, fmt.Errorf("%s: larger than %d bytes, which no config needs", path, maxConfigSize)
	}
	text := strings.TrimPrefix(string(data), "\ufeff") // as Windows editors write it
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: something follows the closing brace", path)
	}
	if err := c.compile(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func (c *Config) compile() error {
	if c.MaxFileSize < 0 {
		return errors.New("max_file_size must not be negative")
	}
	for _, g := range c.Allow.Paths {
		if strings.Trim(g, "./") == "" {
			return fmt.Errorf("allow.paths: %q names no file", g)
		}
		re := Glob(g)
		if everyFile(re) {
			return fmt.Errorf("allow.paths: %q matches every file, so nothing would be scanned", g)
		}
		c.allowPaths = append(c.allowPaths, re)
	}
	for _, r := range c.Allow.Regexes {
		re, err := regexp.Compile(r)
		if err != nil {
			return fmt.Errorf("allow.regexes: %w", err)
		}
		if re.MatchString("") {
			return fmt.Errorf("allow.regexes: %q matches everything, so no secret would ever be reported", r)
		}
		if everyValue(re) {
			return fmt.Errorf("allow.regexes: %q matches any value, so no secret would ever be reported", r)
		}
		c.allowRes = append(c.allowRes, re)
	}
	return nil
}

// AllowedPath reports whether a slash-separated path is excluded by allow.paths.
func (c *Config) AllowedPath(p string) bool {
	for _, re := range c.allowPaths {
		if re.MatchString(p) {
			return true
		}
	}
	return false
}

// AllowedSecret reports whether a secret matches allow.regexes.
func (c *Config) AllowedSecret(s string) bool {
	for _, re := range c.allowRes {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// Rules returns the built-in rules minus the disabled ones, plus the custom rules.
func (c *Config) Rules() ([]*rules.Rule, []*rules.PathRule, error) {
	builtin := rules.Builtin()
	known := map[string]bool{classifierID: true, awsPairID: true}
	for _, r := range builtin {
		known[r.ID] = true
	}
	for _, r := range rules.BuiltinPaths() {
		known[r.ID] = true
	}
	for _, cr := range c.Custom {
		if !ruleID.MatchString(cr.ID) {
			return nil, nil, fmt.Errorf("rule %q: an id has letters, digits, dots, dashes and underscores, at most 64", cr.ID)
		}
		if known[cr.ID] {
			return nil, nil, fmt.Errorf("rule %s: there is already a rule with this id", cr.ID)
		}
		known[cr.ID] = true
	}
	off := map[string]bool{}
	for _, id := range c.Disable {
		if !known[id] {
			return nil, nil, fmt.Errorf("disable: there is no rule %q (see hushhound rules)", id)
		}
		off[id] = true
	}
	var content []*rules.Rule
	for _, r := range builtin {
		if !off[r.ID] {
			content = append(content, r)
		}
	}
	for _, cr := range c.Custom {
		if cr.ID == "" || cr.Regex == "" {
			return nil, nil, errors.New("custom rules need an id and a regex")
		}
		re, err := regexp.Compile(cr.Regex)
		if err != nil {
			return nil, nil, fmt.Errorf("rule %s: %w", cr.ID, err)
		}
		if cr.Group < 0 || cr.Group > re.NumSubexp() {
			return nil, nil, fmt.Errorf("rule %s: group %d does not exist", cr.ID, cr.Group)
		}
		if re.MatchString("") {
			return nil, nil, fmt.Errorf("rule %s: the regex matches an empty string", cr.ID)
		}
		sev := rules.Severity(strings.ToLower(cr.Severity))
		switch sev {
		case "":
			sev = rules.Medium
		case rules.High, rules.Medium, rules.Low:
		default:
			return nil, nil, fmt.Errorf("rule %s: severity must be low, medium or high, not %q", cr.ID, cr.Severity)
		}
		kw := make([]string, len(cr.Keywords))
		for i, k := range cr.Keywords {
			kw[i] = strings.ToLower(k)
		}
		desc := cr.Description
		if desc == "" {
			desc = cr.ID
		}
		if !off[cr.ID] {
			content = append(content, &rules.Rule{ID: cr.ID, Description: desc, Severity: sev, Keywords: kw, Regex: re, Group: cr.Group, Entropy: cr.Entropy})
		}
	}
	if len(content) == 0 && off[classifierID] {
		return nil, nil, errors.New("disable: no rule is left, so no secret would ever be reported")
	}
	var paths []*rules.PathRule
	for _, r := range rules.BuiltinPaths() {
		if !off[r.ID] {
			paths = append(paths, r)
		}
	}
	return content, paths, nil
}

// Glob turns a gitignore-style glob into a regexp over slash-separated paths:
// "*" matches within one segment, "**" across segments, "?" one character. A pattern
// without "/" matches the base name anywhere ("*.min.js"); a leading "/" ties it to the scanned
// directory ("/build/"). Brackets stand for themselves, as in the route file "pages/[id].js", and
// so does "!".
func Glob(g string) *regexp.Regexp {
	g = strings.TrimPrefix(g, "./")
	anywhere := !strings.Contains(strings.TrimSuffix(g, "/"), "/")
	g = strings.TrimPrefix(g, "/")
	dir := strings.HasSuffix(g, "/")
	g = strings.TrimSuffix(g, "/")
	var b strings.Builder
	b.WriteString("^")
	if anywhere || strings.HasPrefix(g, "**/") {
		b.WriteString("(?:.*/)?")
		g = strings.TrimPrefix(g, "**/")
	}
	for i := 0; i < len(g); i++ {
		switch c := g[i]; c {
		case '*':
			if i+1 < len(g) && g[i+1] == '*' {
				i++
				if i+1 < len(g) && g[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			// byte by byte would break up letters outside ASCII
			r, n := utf8.DecodeRuneInString(g[i:])
			b.WriteString(regexp.QuoteMeta(string(r)))
			i += n - 1
		}
	}
	if dir {
		b.WriteString("/.*")
	} else {
		b.WriteString("(?:/.*)?") // a directory pattern also covers what is inside it
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

// ruleID is what a custom rule's id may be. It is printed in every report format, Markdown and
// terminal included, and comes from the scanned repository.
var ruleID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// everyValue reports a pattern that matches values with nothing in common, such as . or .{8,}.
func everyValue(re *regexp.Regexp) bool {
	for _, v := range []string{"qwertyuiopasdfghjklzxcvbnmqwertyuiopasdf", "MNBVCXZLKJHGFDSAPOIUYTREWQMNBVCXZLKJHGFD", "5049382716504938271650493827165049382716"} {
		if !re.MatchString(v) {
			return false
		}
	}
	return true
}

// everyFile reports a glob that leaves nothing to scan, such as ** or *.
func everyFile(re *regexp.Regexp) bool {
	for _, p := range []string{"a", "main.go", "src/app/settings.py", ".env", "deploy/.aws/credentials"} {
		if !re.MatchString(p) {
			return false
		}
	}
	return true
}

// awsPairID is what --verify calls an AWS key ID and secret together (verify.AWSPair). A custom
// rule with this id could have its matches sent to AWS.
const awsPairID = "aws-access-key-pair"
