// Package ml finds secrets that no fixed pattern describes: a value next to a secret-looking
// name is a candidate, and a small gradient-boosted tree model, trained on Samsung's labeled
// CredData benchmark, decides from about forty features whether it is a real credential.
package ml

import (
	"bytes"
	"regexp"
	"strings"
)

// Candidate is a value that might be a secret, with the name it is assigned to.
type Candidate struct {
	Name   string
	Value  string
	Start  int    // byte offset of the value in the line
	Kind   string // assign, call, flag, xml
	Quoted bool
	Op     string
}

// A name is secret-looking when it contains one of the long stems anywhere (dbPassword,
// MY_SECRET_KEY, accesstoken) or has one of the short words as a whole part (pass, x-auth,
// api_key, sessionId). Matching short words anywhere would flag compass, passive, monkey and
// author.
var (
	longStems  = []string{"password", "passwd", "passphrase", "secret", "token", "credential", "apikey", "privatekey", "privkey", "authorization", "passcode"}
	shortWords = map[string]bool{"pass": true, "pwd": true, "pw": true, "key": true, "keys": true, "auth": true,
		"cred": true, "creds": true, "salt": true, "session": true, "sessionid": true, "sid": true, "cookie": true,
		"otp": true, "totp": true, "bearer": true, "jwt": true, "nonce": true, "seed": true, "pin": true,
		"signature": true, "sig": true, "hmac": true, "private": true}
	// nameWords prefilter lines: every long stem and short word starts with one of these.
	nameWords = []string{"pass", "pw", "secret", "token", "cred", "apikey", "priv", "auth", "key", "salt",
		"session", "sid", "cookie", "otp", "totp", "bearer", "jwt", "nonce", "seed", "pin", "sig", "hmac"}
)

// notSecretParts mark names of protocol constants and examples: plugin handshake cookies
// (MagicCookieValue) are public by design, and example_password is meant to be read.
var notSecretParts = map[string]bool{"magic": true, "handshake": true, "example": true, "sample": true,
	"dummy": true, "fake": true, "placeholder": true, "mock": true}

func secretName(name string) bool {
	secret, excluded := false, false
	eachPart(name, func(part []byte) {
		if notSecretParts[string(part)] {
			excluded = true
		} else if shortWords[string(part)] {
			secret = true
		}
	})
	if excluded {
		return false
	}
	if secret {
		return true
	}
	var buf [128]byte
	if len(name) > len(buf) {
		return false
	}
	l := buf[:len(name)]
	for i := 0; i < len(name); i++ {
		l[i] = name[i]
		if l[i] >= 'A' && l[i] <= 'Z' {
			l[i] += 'a' - 'A'
		}
	}
	for _, w := range longStems {
		if bytes.Contains(l, []byte(w)) {
			return true
		}
	}
	return false
}

// eachPart calls f with each part of an identifier, split at separators and camelCase humps
// and lowercased: "X-Auth-Token" → x auth token, "apiKey" → api key, "SESSION_ID" → session id.
// It does not allocate: the scanner calls it for every candidate name.
func eachPart(name string, f func([]byte)) {
	var buf [64]byte
	n := 0
	lastLower := false
	flush := func() {
		if n > 0 && n <= len(buf) {
			f(buf[:n])
		}
		n, lastLower = 0, false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		upper, lower, digit := c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9'
		if !upper && !lower && !digit {
			flush()
			continue
		}
		if upper && lastLower {
			flush()
		}
		if upper {
			c += 'a' - 'A'
		}
		if n < len(buf) {
			buf[n] = c
		}
		n++
		lastLower = lower
	}
	flush()
}

// hashPrefix marks package checksums and password hashes (pbkdf2, bcrypt, argon2, yescrypt, scrypt, crypt, LDAP),
// which sit next to names like key and password but are not themselves secrets.
var hashPrefix = regexp.MustCompile(`^(?:(?:sha1|sha224|sha256|sha384|sha512|md5|h1|blake2b?)[:\-]|pbkdf2|\$(?:2[aby]|argon2i?d?|[1567]|apr1|y|gy|sha1|md5)\$|\{S?SHA)`)

// lockFiles are generated dependency manifests full of checksums and never hold secrets.
var lockFiles = map[string]bool{"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"uv.lock": true, "poetry.lock": true, "pipfile.lock": true, "cargo.lock": true, "go.sum": true,
	"composer.lock": true, "gemfile.lock": true, "podfile.lock": true, "pubspec.lock": true,
	"packages.lock.json": true, "bun.lock": true, "flake.lock": true, "mix.lock": true}

// SkipFile reports files the classifier never looks at.
func SkipFile(path string) bool {
	base := path
	if i := strings.LastIndexAny(path, "/\\"); i >= 0 {
		base = path[i+1:]
	}
	return lockFiles[strings.ToLower(base)]
}

// Candidates extracts the values on a line that sit next to a secret-looking name:
//
//	password = "v"   apiKey: v   "token" => 'v'   setSecret("v")   --token v   <key>v</key>
//
// It is a single left-to-right pass from each name word, no regular expressions: the
// classifier runs on every line that mentions a key or a token, so this is the hot path.
func Candidates(line string) []Candidate {
	if len(line) > 4000 {
		return nil // minified code and data blobs: the rules handle those
	}
	var out []Candidate
	for i := 0; i < len(line); {
		w := wordAt(line, i)
		if w == 0 {
			i++
			continue
		}
		// the whole identifier around the word
		s, e := i, i+w
		for s > 0 && s > i-60 && identByte(line[s-1]) {
			s--
		}
		for e < len(line) && e < i+w+60 && identByte(line[e]) {
			e++
		}
		i = e
		name := line[s:e]
		kind := "assign"
		if strings.HasPrefix(name, "-") && (s == 0 || line[s-1] == ' ' || line[s-1] == '\t') {
			kind, name = "flag", strings.TrimLeft(name, "-")
		} else if s > 0 && line[s-1] == '<' {
			kind = "xml"
		}
		name = strings.TrimRight(name, ".-")
		if !secretName(name) {
			continue
		}
		if c, ok := valueAfter(line, e, kind); ok {
			c.Name = name
			// <add key="DbPassword" value="..."/>: the key attribute names the value attribute
			if strings.EqualFold(name, "key") && c.Quoted {
				rest := line[c.Start+len(c.Value)+1:]
				v := strings.Index(strings.ToLower(rest), "value")
				if v < 0 || v > 4 {
					continue
				}
				vc, ok := valueAfter(line, c.Start+len(c.Value)+1+v+5, "assign")
				if !ok || !secretName(c.Value) {
					continue
				}
				vc.Name, c = c.Value, vc
				i = c.Start + len(c.Value)
			}
			if !hashPrefix.MatchString(c.Value) {
				out = append(out, c)
			}
		}
	}
	return out
}

func identByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-' || b == '.' || b == '$' || b == '@'
}

// valueAfter parses what follows a name at j: closing quotes or brackets, an operator, and
// the value.
func valueAfter(line string, j int, kind string) (Candidate, bool) {
	c := Candidate{Kind: kind}
	n := len(line)
	switch kind {
	case "xml":
		if j >= n || line[j] != '>' {
			return c, false
		}
		k := j + 1
		for k < n && line[k] != '<' && k-j <= 300 {
			k++
		}
		if k >= n || k-j-1 < 4 {
			return c, false
		}
		c.Op, c.Start, c.Value = ">", j+1, line[j+1:k]
		return c, true
	case "flag":
		if j >= n || (line[j] != ' ' && line[j] != '=') {
			return c, false
		}
		c.Op = "--"
		j++
	default:
		for j < n && (line[j] == '"' || line[j] == '\'' || line[j] == ']' || line[j] == '\\') {
			j++
		}
		for j < n && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		if j >= n {
			return c, false
		}
		switch {
		case strings.HasPrefix(line[j:], ":="), strings.HasPrefix(line[j:], "=>"), strings.HasPrefix(line[j:], "->"):
			c.Op, j = line[j:j+2], j+2
		case line[j] == '=' || line[j] == ':':
			if j+1 < n && (line[j+1] == '=' || line[j+1] == ':') {
				return c, false // a comparison or a C++/Ruby scope, not an assignment
			}
			c.Op, j = line[j:j+1], j+1
		case line[j] == '(':
			c.Kind, c.Op, j = "call", "(", j+1
		default:
			return c, false
		}
	}
	for j < n && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	if j >= n {
		return c, false
	}
	// JSON inside a string: {\"sig\":\"v\"}
	if line[j] == '\\' && j+1 < n && (line[j+1] == '"' || line[j+1] == '\'') {
		q := line[j+1]
		k := strings.Index(line[j+2:], "\\"+string(q))
		if k < 4 || k > 300 {
			return c, false
		}
		v := line[j+2 : j+2+k]
		if strings.TrimSpace(v) != v {
			return c, false
		}
		c.Quoted, c.Start, c.Value = true, j+2, v
		return c, true
	}
	q := line[j]
	if q == '"' || q == '\'' || q == '`' {
		k := strings.IndexByte(line[j+1:], q)
		if k < 4 || k > 300 {
			return c, false
		}
		v := line[j+1 : j+1+k]
		if strings.TrimSpace(v) != v {
			return c, false // the gap between two literals: "token(" + x + ")"
		}
		c.Quoted, c.Start, c.Value = true, j+1, v
		return c, true
	}
	if c.Kind == "call" {
		return c, false // only literal arguments
	}
	k := j
	for k < n && k-j < 300 && !strings.ContainsRune(" \t\"'`,;()[]{}", rune(line[k])) {
		k++
	}
	if k-j < 4 || (k < n && (line[k] == '(' || line[k] == '[')) {
		return c, false // a call or an index, not a literal: x = compare(...), x = env["KEY"]
	}
	c.Start, c.Value = j, line[j:k]
	return c, true
}

// HasKeyword reports whether a line contains any name word, case-insensitively.
func HasKeyword(line string) bool {
	for i := 0; i < len(line); i++ {
		if wordAt(line, i) > 0 {
			return true
		}
	}
	return false
}

// byFirst lists the name words by their first letter.
var byFirst = func() (t [256][]string) {
	for _, w := range nameWords {
		t[w[0]] = append(t[w[0]], w)
	}
	return
}()

// wordAt returns the length of the name word starting at line[i], or 0.
func wordAt(line string, i int) int {
	ws := byFirst[line[i]|0x20]
	if ws == nil || line[i] < 'A' {
		return 0
	}
outer:
	for _, w := range ws {
		if len(line)-i < len(w) {
			continue
		}
		for k := 1; k < len(w); k++ {
			if line[i+k]|0x20 != w[k] {
				continue outer
			}
		}
		return len(w)
	}
	return 0
}

// Keywords are the lowercase words a line must contain for Candidates to find anything; the
// scanner feeds them to its keyword automaton.
func Keywords() []string { return nameWords }
