package ml

import (
	"math"
	"path"
	"regexp"
	"strings"

	"github.com/shizukaprotect/hushhound/internal/rules"
)

// FeatureNames lists the features in the order Features returns them. The model file stores
// this list and loading fails if it differs, so a model can never be applied to the wrong
// features.
var FeatureNames = []string{
	"len", "log_len", "entropy", "entropy_per_len", "class_changes",
	"frac_lower", "frac_upper", "frac_digit", "frac_special", "n_classes",
	"is_hex", "is_b64", "is_uuid", "is_digits", "has_space_like", "longest_letter_run", "vowel_frac",
	"placeholder", "words_only", "const_name", "path_or_url", "var_ref", "call_like", "repeat",
	"quoted", "op_colon", "op_assign", "op_arrow", "kind_call", "kind_flag", "kind_xml",
	"name_pass", "name_secret", "name_token", "name_key", "name_auth", "name_api", "name_private",
	"name_salt", "name_session", "name_client", "name_hash", "name_id", "name_user", "name_url",
	"name_file", "name_type", "name_len",
	"path_test", "path_doc", "path_example", "ext_code", "ext_config", "ext_doc", "ext_env",
	"line_comment", "line_example", "line_len", "value_eq_name",
}

var (
	hexRe   = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	b64Re   = regexp.MustCompile(`^[A-Za-z0-9+/_\-]+={0,2}$`)
	uuidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	wordsRe = regexp.MustCompile(`^[A-Za-z]+(?:[\-_./|:][A-Za-z]*)*$`)
	constRe = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
	varRe   = regexp.MustCompile(`^\$|\$\{|\{\{|%\(|^@|process\.env|os\.environ|getenv|\.get\(|System\.`)
)

var codeExt = map[string]bool{".go": true, ".py": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true,
	".java": true, ".kt": true, ".cs": true, ".rb": true, ".php": true, ".c": true, ".cc": true, ".cpp": true,
	".h": true, ".rs": true, ".swift": true, ".scala": true, ".m": true, ".sh": true, ".ps1": true, ".groovy": true}
var configExt = map[string]bool{".yml": true, ".yaml": true, ".json": true, ".ini": true, ".cfg": true,
	".conf": true, ".toml": true, ".properties": true, ".xml": true, ".config": true, ".tf": true, ".hcl": true}
var docExt = map[string]bool{".md": true, ".txt": true, ".rst": true, ".adoc": true, ".html": true, ".ipynb": true}

func b(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

func has(s string, words ...string) float64 {
	for _, w := range words {
		if strings.Contains(s, w) {
			return 1
		}
	}
	return 0
}

// Features describes a candidate for the model. file is the slash-separated path.
func Features(c Candidate, line, file string) []float64 {
	v := c.Value
	n := float64(len(v))
	var lo, up, di, sp float64
	for i := 0; i < len(v); i++ {
		ch := v[i]
		switch {
		case ch >= 'a' && ch <= 'z':
			lo++
		case ch >= 'A' && ch <= 'Z':
			up++
		case ch >= '0' && ch <= '9':
			di++
		default:
			sp++
		}
	}
	classes := b(lo > 0) + b(up > 0) + b(di > 0) + b(sp > 0)
	run, best, vowels, letters := 0, 0, 0.0, 0.0
	for i := 0; i < len(v); i++ {
		ch := v[i] | 0x20
		if ch >= 'a' && ch <= 'z' {
			run++
			letters++
			if strings.IndexByte("aeiou", ch) >= 0 {
				vowels++
			}
			if run > best {
				best = run
			}
		} else {
			run = 0
		}
	}
	vf := 0.0
	if letters > 0 {
		vf = vowels / letters
	}
	ent := rules.Entropy(v)
	name := strings.ToLower(c.Name)
	lp := strings.ToLower(file)
	ext := strings.ToLower(path.Ext(file))
	base := strings.ToLower(path.Base(file))
	tl := strings.TrimSpace(line)
	ll := strings.ToLower(line)
	repeat := 0.0
	if len(v) >= 4 && (strings.Count(v, v[:1]) == len(v) || strings.Count(v, v[:2]) == len(v)/2) {
		repeat = 1
	}
	return []float64{
		n, math.Log1p(n), ent, ent / math.Max(1, math.Log2(n+1)), rules.ClassChanges(v),
		lo / n, up / n, di / n, sp / n, classes,
		b(hexRe.MatchString(v)), b(b64Re.MatchString(v)), b(uuidRe.MatchString(v)), b(di == n), b(strings.ContainsAny(v, "%+")), float64(best), vf,
		b(rules.IsPlaceholder(v)), b(wordsRe.MatchString(v)), b(constRe.MatchString(v)),
		b(strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.Contains(v, "://")),
		b(varRe.MatchString(v)), b(strings.ContainsAny(v, "()")), repeat,
		b(c.Quoted), b(c.Op == ":"), b(c.Op == "=" || c.Op == ":="), b(c.Op == "=>" || c.Op == "->"),
		b(c.Kind == "call"), b(c.Kind == "flag"), b(c.Kind == "xml"),
		has(name, "pass", "pwd"), has(name, "secret"), has(name, "token"), has(name, "key"), has(name, "auth"),
		has(name, "api"), has(name, "private"), has(name, "salt"), has(name, "session", "cookie"),
		has(name, "client"), has(name, "hash", "sign", "nonce"), has(name, "id"), has(name, "user", "login"),
		has(name, "url", "uri", "host", "endpoint"), has(name, "file", "path", "dir"), has(name, "type", "name", "len", "size", "count", "field"),
		float64(len(name)),
		b(rules.IsTestPathish(lp)), has(lp, "/doc", "docs/", "readme"), has(lp, "example", "sample", "demo", "tutorial"),
		b(codeExt[ext]), b(configExt[ext]), b(docExt[ext]), b(strings.HasPrefix(base, ".env") || ext == ".env"),
		b(strings.HasPrefix(tl, "//") || strings.HasPrefix(tl, "#") || strings.HasPrefix(tl, "*") || strings.HasPrefix(tl, "/*") || strings.HasPrefix(tl, "<!--")),
		has(ll, "example", "sample", "dummy", "fake", "todo", "changeme", "your_", "xxxx"), math.Log1p(float64(len(line))),
		b(strings.EqualFold(v, c.Name)),
	}
}
