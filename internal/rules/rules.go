// Package rules holds hushhound's detectors: token formats with a known shape, private keys,
// credentials in URLs, and a generic "secret = value" rule gated by entropy.
package rules

import (
	"encoding/base64"
	"hash/crc32"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Severity of a finding.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
)

// Rank orders severities: low is 0, high is 2.
func (s Severity) Rank() int {
	switch s {
	case High:
		return 2
	case Medium:
		return 1
	}
	return 0
}

// Rule detects one kind of secret in a line of text.
type Rule struct {
	ID          string
	Description string
	Severity    Severity
	// Keywords are lowercase strings, one of which must occur in the line before the regex
	// runs. They keep the scan fast: most lines are rejected with a substring search.
	Keywords []string
	Regex    *regexp.Regexp
	// Group is the submatch holding the secret itself (0 = the whole match).
	Group int
	// Entropy requires the secret to look random (see LooksRandom).
	Entropy bool
	// Check, if set, must return true for the match to count (checksums, structure).
	Check func(secret string) bool
	// When, if set, is a custom rule's own condition on a match and the line and file it is in.
	When func(secret, line, path string) bool
	// Reject, if set, drops a match when the whole matched text matches it (a password in a
	// URL that points at localhost, say).
	Reject *regexp.Regexp
	// Pre, if set, is a cheap test the line must pass before the regex runs.
	Pre func(line string) bool
	// Glued, if set, rejects a match whose first character follows one of these bytes. It
	// stands in for a leading boundary group such as (?:^|[^A-Za-z0-9]), which would stop
	// the regexp package from jumping straight to the token's literal prefix.
	Glued string
	// Verified marks rules whose matches pass a checksum: such a token is real wherever it
	// appears, so a test file does not lower its severity.
	Verified bool
	// Generated marks rules whose matches a provider's machine made, with enough random
	// characters that nobody can find one by guessing. See Unguessable.
	Generated bool
}

// PathRule flags a file by its name alone: files that should never be committed.
type PathRule struct {
	ID          string
	Description string
	Severity    Severity
	Pattern     *regexp.Regexp // matched against the slash-separated path
	// Except lists names that match Pattern but are safe (".env.example").
	Except *regexp.Regexp
}

// Match is one secret found in a line.
type Match struct {
	Rule   *Rule
	Secret string
	Start  int // byte offset of the secret in the line
}

// FindAll runs the rule on one line, checking its keywords first. lower is the line in
// lowercase.
func (r *Rule) FindAll(line, lower string) []Match {
	if len(r.Keywords) > 0 {
		hit := false
		for _, k := range r.Keywords {
			if strings.Contains(lower, k) {
				hit = true
				break
			}
		}
		if !hit {
			return nil
		}
	}
	return r.Match(line)
}

// Match runs the rule's regex and checks on a line whose keywords were already found (the
// scanner's prefilter does that for all rules at once).
func (r *Rule) Match(line string) []Match {
	out, _ := r.match(line, 0, len(line), line)
	return out
}

// match runs the rule on line[from:to]. edge reports a regex match that touched a cut that
// is not the end of the line, where the window may have shortened or split a secret.
func (r *Rule) match(line string, from, to int, _ string) (out []Match, edge bool) {
	if r.Pre != nil && !r.Pre(line[from:to]) {
		return nil, false
	}
	part := line[from:to]
	for _, idx := range r.Regex.FindAllStringSubmatchIndex(part, -1) {
		if (idx[0] == 0 && from > 0) || (idx[1] == len(part) && to < len(line)) {
			return nil, true
		}
		if r.Glued != "" && from+idx[0] > 0 && strings.IndexByte(r.Glued, line[from+idx[0]-1]) >= 0 {
			continue
		}
		s, e := idx[2*r.Group], idx[2*r.Group+1]
		if s < 0 || s == e {
			continue
		}
		secret := part[s:e]
		if r.Reject != nil && r.Reject.MatchString(part[idx[0]:idx[1]]) {
			continue
		}
		if r.Entropy && !LooksRandom(secret) {
			continue
		}
		if r.Check != nil && !r.Check(secret) {
			continue
		}
		out = append(out, Match{Rule: r, Secret: secret, Start: from + s})
	}
	return out, false
}

// LongLine is the length past which MatchLong looks only near the rule's keywords.
const LongLine = 4096

// Window sizes around a keyword: a secret's name or scheme sits shortly before it, and a
// private key or a long token can follow for several kilobytes.
const (
	windowBefore = 1024
	windowAfter  = 8192
)

// MatchLong is Match for a line that may be very long, such as minified code or a line of
// an archive. lower is the line in ASCII lower case. Past LongLine bytes it runs the regex
// only in windows around the rule's keywords, since running a regex over a whole
// megabyte-long line for each candidate rule is most of the cost of a scan. A match that
// reaches the edge of a window is checked again on the whole line.
func (r *Rule) MatchLong(line, lower string) []Match {
	if len(line) <= LongLine || len(r.Keywords) == 0 || len(lower) != len(line) {
		return r.Match(line)
	}
	var spans [][2]int
	for _, k := range r.Keywords {
		for off := 0; ; {
			i := strings.Index(lower[off:], k)
			if i < 0 {
				break
			}
			p := off + i
			spans = append(spans, [2]int{max(0, p-windowBefore), min(len(line), p+len(k)+windowAfter)})
			off = p + len(k)
		}
	}
	if len(spans) == 0 {
		return r.Match(line)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	merged := spans[:1]
	for _, w := range spans[1:] {
		last := &merged[len(merged)-1]
		if w[0] <= last[1] {
			last[1] = max(last[1], w[1])
		} else {
			merged = append(merged, w)
		}
	}
	var out []Match
	for _, w := range merged {
		ms, edge := r.match(line, w[0], w[1], lower)
		if edge {
			return r.Match(line)
		}
		out = append(out, ms...)
	}
	return out
}

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Base62CRC32 encodes the CRC32 of body as six base62 digits, the checksum GitHub and npm put
// at the end of their tokens.
func Base62CRC32(body string) string {
	v := crc32.ChecksumIEEE([]byte(body))
	out := []byte("000000")
	for i := 5; i >= 0 && v > 0; i-- {
		out[i] = base62[v%62]
		v /= 62
	}
	return string(out)
}

// checksumTail validates "<prefix><30 random chars><6 checksum chars>": a token made up for a
// README or a test fails this, so only real tokens are reported.
func checksumTail(prefix string) func(string) bool {
	return func(tok string) bool {
		body := strings.TrimPrefix(tok, prefix)
		if len(body) != 36 {
			return false
		}
		return Base62CRC32(body[:30]) == body[30:]
	}
}

var genericNames = []string{"secret", "token", "passw", "pwd", "key", "auth", "cred"}

// assignmentAfterName is the generic rule's cheap pre-check: somewhere a secret-looking name is
// followed, within 25 bytes, by = or :, and then by at least 16 bytes of value. Most lines that
// merely mention "key" fail it without running the regex.
func assignmentAfterName(line string) bool {
	lower := strings.ToLower(line)
	for _, n := range genericNames {
		for from := 0; ; {
			i := strings.Index(lower[from:], n)
			if i < 0 {
				break
			}
			at := from + i + len(n)
			end := at + 25
			if end > len(lower) {
				end = len(lower)
			}
			if j := strings.IndexAny(lower[at:end], "=:"); j >= 0 && len(lower)-(at+j) > 16 {
				return true
			}
			from = at
		}
	}
	return false
}

// basicCredentials accepts base64 that decodes to "user:password", the shape of HTTP Basic
// credentials, so a random base64 blob after "Basic" or "auth" is not reported.
func basicCredentials(v string) bool {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
	}
	if err != nil || !utf8.Valid(raw) {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if user == "Aladdin" && pass == "open sesame" {
		return false // the example from RFC 7617, quoted in many HTTP libraries
	}
	return ok && user != "" && len(pass) >= 4 && !IsPlaceholder(pass)
}

// localHosts matches a URL whose host is this machine or a name reserved for examples and
// tests (RFC 2606, RFC 6761): credentials for those reach nothing outside a developer's laptop.
var localHosts = regexp.MustCompile(`(?i)@(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[(?:0*:){1,7}0*1?\]|[a-z0-9.\-]*\.?example(?:\.(?:com|org|net))?|[a-z0-9.\-]+\.(?:test|local|invalid|localhost))$`)

// noURLPassword matches URLs whose "password" protects nothing: localHosts, and CVS roots written as
// URLs, where the first word is the access method and the second the user (cvs://:pserver:anoncvs@host).
var noURLPassword = regexp.MustCompile(localHosts.String() + `|^cvs://:[a-z]+:[^:@]*@`)

var (
	// words joined by separators: identifiers, header names, routes, file names
	wordsOnly = regexp.MustCompile(`^[A-Za-z]+(?:[\-_./|:][A-Za-z]*)*$`)
	// CONSTANT_NAMES
	constName = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
	// UUIDs and other dash-grouped hex are identifiers far more often than secrets
	hexGroups = regexp.MustCompile(`^[0-9a-fA-F]+(?:-[0-9a-fA-F]+)+$`)
	// password hashes (Django, bcrypt, crypt(3), Argon2): stored hashes, not credentials
	passwordHash = regexp.MustCompile(`^(?:pbkdf2_sha\d+\$|bcrypt(?:_sha256)?\$|argon2|scrypt\$|md5\$|sha1\$|crypt\$|\$2[abxy]?\$|\$argon2|\$[156]\$|\$y\$|\{SSHA\}|\{SHA\})`)
)

// plausibleGenericSecret filters the values the generic rule finds: entropy alone flags too
// many file paths, URLs, identifiers and hashes.
func plausibleGenericSecret(v string) bool {
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") ||
		strings.HasPrefix(v, "~/") || strings.Contains(v, "://") {
		return false
	}
	if wordsOnly.MatchString(v) || constName.MatchString(v) || hexGroups.MatchString(v) || passwordHash.MatchString(v) {
		return false
	}
	// a value in a checksummed token format is the dedicated rule's call: if that rule rejected
	// it, the checksum is wrong and the token made up
	for _, prefix := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "npm_"} {
		if strings.HasPrefix(v, prefix) {
			return false
		}
	}
	// identifiers are made of words: few switches between lowercase, uppercase and digits
	if ClassChanges(v) < 0.3 {
		return false
	}
	// generated secrets almost always mix letters and digits
	return strings.ContainsAny(v, "0123456789") && strings.IndexFunc(v, func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
	}) >= 0
}

// wordBytes are the bytes \b treats as part of a word.
const wordBytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"

// plausibleSQLPassword skips placeholders, variables and the hashes MySQL accepts in place of
// a password.
func plausibleSQLPassword(v string) bool {
	if IsPlaceholder(v) || strings.ContainsAny(v[:1], "$<{%:@?*") || strings.HasPrefix(v, "*") {
		return false
	}
	if passwordHash.MatchString(v) || wordsOnly.MatchString(v) && len(v) < 10 {
		return false
	}
	return strings.ContainsAny(strings.ToLower(v), "0123456789!#&+-_.,^~") || ClassChanges(v) >= 0.3
}

// tokenEnd ends a token of fixed length whose last character may be a dash. After a dash, \b would
// ask for a letter or digit, so it misses such a token exactly where it ends.
const tokenEnd = `(?:$|[^A-Za-z0-9_])`

// re compiles with a word boundary that also works next to quotes, '=' and ':'.
func re(expr string) *regexp.Regexp { return regexp.MustCompile(expr) }

// Builtin returns the built-in content rules: the hand-written ones below, the prefix-based
// provider tokens from tokens.go, and the keyword-context rules from context.go. Each call returns fresh values, so callers may
// filter or extend the list.
func Builtin() []*Rule {
	out := core()
	for _, r := range out {
		r.Generated = !chosenByPeople[r.ID]
	}
	for _, t := range TokenFormats() {
		out = append(out, t.Rule())
	}
	for _, c := range ContextFormats() {
		out = append(out, c.Rule())
	}
	return out
}

// chosenByPeople lists the hand-written rules whose match may be a password someone thought
// up, or may hold no secret material at all.
var chosenByPeople = map[string]bool{
	"sql-password": true, "sql-password-quoted": true, "url-credentials": true,
	"curl-user-password": true, "basic-auth-header": true, "docker-config-auth": true,
	"npmrc-auth": true, "generic-secret": true, "bearer-token-header": true,
	"ntlm-authenticate": true,
	"private-key":       true, // the match is the header; the scanner looks at the key's body
	"putty-private-key": true, // the match is the file's first line, the same for every key
}

func core() []*Rule {
	return []*Rule{
		{ID: "github-pat", Description: "GitHub personal access token (classic)", Severity: High,
			Keywords: []string{"ghp_"}, Regex: re(`\b(ghp_[A-Za-z0-9]{36})\b`), Group: 1, Check: checksumTail("ghp_"), Verified: true},
		{ID: "github-fine-grained-pat", Description: "GitHub fine-grained personal access token", Severity: High,
			Keywords: []string{"github_pat_"}, Regex: re(`\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b`), Group: 1},
		{ID: "github-token", Description: "GitHub OAuth, app or refresh token", Severity: High,
			Keywords: []string{"gho_", "ghu_", "ghs_", "ghr_"}, Regex: re(`\b(gh[ousr]_[A-Za-z0-9]{36})\b`), Group: 1},
		{ID: "gitlab-pat", Description: "GitLab personal access token", Severity: High,
			Keywords: []string{"glpat-"}, Regex: re(`\b(glpat-[A-Za-z0-9_\-]{20,})`), Group: 1},
		{ID: "aws-access-key-id", Description: "AWS access key ID", Severity: High,
			Keywords: []string{"akia", "asia"}, Regex: re(`\b((?:AKIA|ASIA)[A-Z2-7]{16})\b`), Group: 1,
			Check: func(s string) bool { return !strings.HasSuffix(s, "EXAMPLE") }},
		{ID: "aws-secret-access-key", Description: "AWS secret access key", Severity: High,
			Keywords: []string{"aws", "secret_access_key", "secretaccesskey"},
			Regex:    re(`(?i)aws.{0,20}?secret.{0,20}?['"=:\s]\s*['"]?([A-Za-z0-9/+]{40})(?:['"\s,;]|$)`), Group: 1, Entropy: true},
		{ID: "google-api-key", Description: "Google API key", Severity: High,
			Keywords: []string{"aiza"}, Regex: re(`\b(AIza[0-9A-Za-z_\-]{35})` + tokenEnd), Group: 1},
		{ID: "slack-token", Description: "Slack token", Severity: High,
			Keywords: []string{"xox"}, Regex: re(`\b(xox[abposr]-[0-9A-Za-z\-]{10,})\b`), Group: 1},
		{ID: "slack-webhook", Description: "Slack incoming webhook URL", Severity: Medium,
			Keywords: []string{"hooks.slack.com"}, Regex: re(`(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})`), Group: 1},
		{ID: "discord-webhook", Description: "Discord webhook URL", Severity: Medium,
			Keywords: []string{"discord"}, Regex: re(`(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,70})`), Group: 1},
		{ID: "stripe-secret-key", Description: "Stripe live secret or restricted key", Severity: High,
			Keywords: []string{"sk_live_", "rk_live_"}, Regex: re(`\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b`), Group: 1},
		{ID: "openai-api-key", Description: "OpenAI API key", Severity: High,
			Keywords: []string{"sk-proj-", "sk-svcacct-", "sk-admin-", "t3blbkfj"},
			Regex:    re(`\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b)`), Group: 1},
		{ID: "anthropic-api-key", Description: "Anthropic API key", Severity: High,
			Keywords: []string{"sk-ant-"}, Regex: re(`\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})`), Group: 1},
		{ID: "npm-token", Description: "npm access token", Severity: High,
			Keywords: []string{"npm_"}, Regex: re(`\b(npm_[A-Za-z0-9]{36})\b`), Group: 1, Check: checksumTail("npm_"), Verified: true},
		{ID: "pypi-token", Description: "PyPI upload token", Severity: High,
			Keywords: []string{"pypi-ageichlwas5vcmc"}, Regex: re(`\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})`), Group: 1},
		{ID: "sendgrid-api-key", Description: "SendGrid API key", Severity: High,
			Keywords: []string{"sg."}, Regex: re(`\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})` + tokenEnd), Group: 1},
		{ID: "twilio-api-key", Description: "Twilio API key", Severity: High,
			Keywords: []string{"sk"}, Regex: re(`(SK[0-9a-f]{32})(?:$|[^A-Za-z0-9_])`), Group: 1, Glued: wordBytes},
		{ID: "telegram-bot-token", Description: "Telegram bot token", Severity: High,
			Keywords: []string{":aa"}, Regex: re(`\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{33})` + tokenEnd), Group: 1},
		{ID: "private-key", Description: "Private key (PEM)", Severity: High,
			Keywords: []string{"private key-----", "private key block-----"}, // the second is PGP's
			Regex:    re(`(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)`), Group: 1},
		{ID: "jwt", Description: "JSON Web Token", Severity: Medium,
			Keywords: []string{"eyj"}, Regex: re(`\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,})`), Group: 1},
		{ID: "paseto", Description: "PASETO token (local tokens are encrypted, public ones signed)", Severity: Medium,
			Keywords: []string{"v1.local.", "v2.local.", "v3.local.", "v4.local.", "v1.public.", "v2.public.", "v3.public.", "v4.public."},
			Regex:    re(`(?:^|[^A-Za-z0-9_.\-])(v[1-4]\.(?:local|public)\.[A-Za-z0-9_\-]{40,})`), Group: 1, Entropy: true},
		// Akamai EdgeGrid client and access tokens (.edgerc). The API host has the same shape
		// followed by ".luna.akamaiapis.net"; a dot after the token rules the host out.
		{ID: "akamai-edgegrid-token", Description: "Akamai EdgeGrid client or access token", Severity: High,
			Keywords: []string{"akab-"},
			Regex:    re(`(akab-[a-z0-9]{16}-[a-z0-9]{16})(?:$|[^A-Za-z0-9_.\-])`), Group: 1, Glued: wordBytes + "-"},
		// Salesforce OAuth access and session tokens: the org ID (00D + 12 or 15 characters),
		// "!", then the token. The org ID alone is not a secret.
		{ID: "salesforce-access-token", Description: "Salesforce access or session token", Severity: High,
			Keywords: []string{"00d"},
			Regex:    re(`(00D[0-9A-Za-z]{12}(?:[0-9A-Za-z]{3})?![0-9A-Za-z._]{60,})`), Group: 1, Glued: wordBytes,
			Pre: func(l string) bool { return strings.Contains(l, "!") }},
		// NATS NKEY seeds: base32, "S" for seed, then the key type (user, account, operator,
		// server, cluster, curve), whose encoding puts an "A" in third place.
		{ID: "nats-nkey-seed", Description: "NATS NKEY seed (private key)", Severity: High,
			Keywords: []string{"sua", "saa", "soa", "sna", "sca", "sxa"},
			Regex:    re(`(?:^|[^A-Za-z0-9])(S[UAONCX]A[A-Z2-7]{55})(?:$|[^A-Za-z0-9])`), Group: 1, Entropy: true,
			Pre: func(l string) bool {
				for _, p := range []string{"SUA", "SAA", "SOA", "SNA", "SCA", "SXA"} {
					if strings.Contains(l, p) {
						return true
					}
				}
				return false
			}},
		// PASERK: serialized keys for PASETO. Only the types that carry secret material.
		{ID: "paserk-secret-key", Description: "PASERK secret or symmetric key", Severity: High,
			Keywords: []string{".local.", ".secret.", ".local-wrap.", ".secret-wrap.", ".local-pw.", ".secret-pw.", ".seal."},
			Regex:    re(`(?:^|[^A-Za-z0-9_.\-])(k[1-4]\.(?:local|secret|local-wrap|secret-wrap|local-pw|secret-pw|seal)\.[A-Za-z0-9_\-.]{40,})`), Group: 1, Entropy: true},
		// SQL that sets a password: MySQL IDENTIFIED BY, PostgreSQL and SQL Server WITH/LOGIN
		// PASSWORD, and the quoted forms PASSWORD('…') and ROLE name PASSWORD '…'.
		{ID: "sql-password", Description: "Password in a SQL statement", Severity: Medium,
			Keywords: []string{"identified", "password"},
			Regex:    re("(?i)\\b(?:(?:create|alter)\\s+(?:user|role|login)|grant)\\b[^;]*?\\b(?:identified(?:\\s+with\\s+['\"]?\\w+['\"]?)?\\s+by|(?:login|encrypted|with)\\s+password(?:\\s*=)?)\\s+['\"]?([^'\"\\s;),`\\\\]{6,})"), Group: 1,
			Check: plausibleSQLPassword},
		{ID: "sql-password-quoted", Description: "Password in a SQL statement", Severity: Medium,
			Keywords: []string{"password"},
			Regex:    re(`(?i)(?:\bpassword\s*\(\s*|\b(?:role|user)\s+\S+\s+password\s+)'([^'\s]{6,})'`), Group: 1,
			Check: plausibleSQLPassword},
		{ID: "url-credentials", Description: "Password in a connection URL", Severity: High,
			Keywords: []string{"://"},
			// the user name may be missing (redis://:password@host), and a scheme is written in any case
			Regex: re(`\b(?:[A-Za-z][A-Za-z0-9+.\-]*)://[^\s:/@'"]*:([^\s/@'"]{6,})@(?:[A-Za-z0-9.\-]+|\[[0-9A-Fa-f:.%]+\])`), Group: 1,
			Check:  func(s string) bool { return !IsPlaceholder(s) && !strings.HasPrefix(s, "$") },
			Reject: noURLPassword},
		{ID: "azure-storage-key", Description: "Azure storage account key", Severity: High,
			Keywords: []string{"accountkey="}, Regex: re(`AccountKey=([A-Za-z0-9+/]{86}==)`), Group: 1},
		{ID: "anthropic-admin-key", Description: "Anthropic admin API key", Severity: High,
			Keywords: []string{"sk-ant-admin"}, Regex: re(`\b(sk-ant-admin01-[A-Za-z0-9_\-]{93}AA)`), Group: 1},
		{ID: "azure-ad-client-secret", Description: "Microsoft Entra ID (Azure AD) client secret", Severity: High,
			Keywords: []string{"q~"}, Regex: re(`(?:^|[\\'"\x60\s>=:(,])([A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.\-]{31,34})(?:$|[\\'"\x60\s<),])`), Group: 1},
		{ID: "mailchimp-api-key", Description: "Mailchimp API key", Severity: High,
			Keywords: []string{"-us"}, Regex: re(`\b([0-9a-f]{32}-us[0-9]{1,2})\b`), Group: 1},
		{ID: "teams-webhook", Description: "Microsoft Teams incoming webhook URL", Severity: Medium,
			Keywords: []string{"webhook.office.com"}, Regex: re(`(https://[a-z0-9\-]+\.webhook\.office\.com/webhookb2/[0-9a-f\-]{36}@[0-9a-f\-]{36}/IncomingWebhook/[0-9a-f]{32}/[0-9a-f\-]{36})`), Group: 1},
		{ID: "twitter-bearer-token", Description: "Twitter / X bearer token", Severity: High,
			Keywords: []string{"aaaaaaaaaaaaaaaaaaaa"}, Regex: re(`\b(A{20,24}[A-Za-z0-9]{4,40}%[0-9A-F]{2}[A-Za-z0-9%]{30,120})`), Group: 1,
			// a real token URL-encodes + and = (%2B, %3D); runs of A in base64 data do not
			Entropy: true},
		{ID: "mapbox-secret-token", Description: "Mapbox secret access token", Severity: High,
			Keywords: []string{"sk.eyj"}, Regex: re(`\b(sk\.eyJ[A-Za-z0-9_\-]{50,}\.[A-Za-z0-9_\-]{20,})`), Group: 1},
		{ID: "facebook-access-token", Description: "Facebook / Meta access token", Severity: High,
			Keywords: []string{"eaa"}, Regex: re(`\b(EAA[A-Za-z0-9]{90,})`), Group: 1, Entropy: true},
		{ID: "onepassword-service-token", Description: "1Password service account token", Severity: High,
			Keywords: []string{"ops_eyj"}, Regex: re(`\b(ops_eyJ[A-Za-z0-9+/_\-]{250,}={0,3})`), Group: 1},
		{ID: "sentry-org-token", Description: "Sentry organization auth token", Severity: High,
			Keywords: []string{"sntrys_"}, Regex: re(`\b(sntrys_eyJ[A-Za-z0-9+/=]{40,}_[A-Za-z0-9+/]{43})`), Group: 1},
		{ID: "putty-private-key", Description: "PuTTY private key file", Severity: High,
			Keywords: []string{"putty-user-key-file-"}, Regex: re(`^(PuTTY-User-Key-File-[0-9]: \S+)`), Group: 1},
		// Any "Basic <base64>", in a header or not: the check that it decodes to user:password
		// keeps this precise.
		{ID: "basic-auth-header", Description: "HTTP Basic credentials (base64 of user:password)", Severity: High,
			Keywords: []string{"basic "}, Regex: re(`(?i)\bbasic\s+([A-Za-z0-9+/]{12,}={0,2})(?:[^A-Za-z0-9+/=]|$)`), Group: 1,
			Check: basicCredentials},
		{ID: "bearer-token-header", Description: "Bearer token", Severity: Medium,
			Keywords: []string{"bearer "}, Regex: re(`(?i)\bbearer\s+([A-Za-z0-9_\-.~+/]{20,}=*)`), Group: 1,
			Entropy: true, Check: func(s string) bool { return plausibleGenericSecret(s) && !strings.HasPrefix(s, "eyJ") }}, // JWTs: the jwt rule
		// NTLM type 3 (authenticate) messages carry a challenge response that can be cracked
		// offline; types 1 and 2 hold no secret and are not reported.
		{ID: "ntlm-authenticate", Description: "NTLM authentication message (crackable challenge response)", Severity: Medium,
			Keywords: []string{"tlrmtvntuaadaaaa"}, Regex: re(`\b(TlRMTVNTUAADAAAA[A-Za-z0-9+/]{40,}={0,2})`), Group: 1},
		{ID: "curl-user-password", Description: "Password passed to curl -u", Severity: High,
			Keywords: []string{"curl"}, Regex: re(`\bcurl\b.*?\s(?:-u|--user)\s+['"]?[^:\s'"]+:([^\s'"@]{6,})`), Group: 1,
			Check: func(s string) bool { return !IsPlaceholder(s) && !strings.HasPrefix(s, "$") }},
		{ID: "wireguard-private-key", Description: "WireGuard private key", Severity: High,
			Keywords: []string{"privatekey"}, Regex: re(`(?i)^\s*PrivateKey\s*=\s*([A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=)`), Group: 1},
		{ID: "docker-config-auth", Description: "Registry credentials in a Docker config file", Severity: High,
			Keywords: []string{`"auth"`}, Regex: re(`"auth"\s*:\s*"([A-Za-z0-9+/]{12,}={0,2})"`), Group: 1, Check: basicCredentials},
		{ID: "npmrc-auth", Description: "Registry credentials in an .npmrc file", Severity: High,
			Keywords: []string{"_auth", "_password"}, Regex: re(`^\s*(?://[^\s=]+:)?(?:_authToken|_auth|_password)\s*=\s*["']?([A-Za-z0-9+/=_\-.]{16,})["']?\s*$`), Group: 1,
			Entropy: true, Check: func(s string) bool { return !strings.HasPrefix(s, "npm_") }},
		{ID: "generic-secret", Description: "High-entropy value assigned to a secret-looking name", Severity: Medium,
			Keywords: []string{"secret", "token", "passw", "pwd", "key", "auth", "cred"},
			// the name, up to 20 more identifier characters (_KEY, _client_secret), an assignment
			// in any common syntax, then the value: quoted, or bare up to the end of the token as in
			// .env, .ini, .properties and YAML files
			Pre: assignmentAfterName,
			Regex: re(`(?i)(?:secret|token|passw(?:or)?d|pwd|key|auth|creds?|credentials?)` +
				`[A-Za-z0-9_\-.]{0,20}["']?\s*(?::=|=>|=|:)\s*["'\x60]?([A-Za-z0-9+/=_\-.~!@#$%^&*]{16,})(?:["'\x60]|[\s;,)]|$)`), Group: 1, Entropy: true,
			Check: plausibleGenericSecret},
	}
}

// fixtureDirs are test-data folders: files there are deliberately committed samples.
const fixtureDirs = `(^|/)(tests?|testdata|test-data|test-fixtures|testfixtures|fixtures|__fixtures__|__mocks__)/`

// BuiltinPaths returns rules that flag files by name.
func BuiltinPaths() []*PathRule {
	return []*PathRule{
		{ID: "dotenv-file", Description: ".env file (usually holds secrets)", Severity: Medium,
			// one or two parts after the name: .env.local, .env.production.local
			Pattern: re(`(^|/)\.env(\.[A-Za-z0-9_\-]+){0,2}$`),
			// the last line: with two parts, also .env.example.local, encrypted files and TypeScript
			// declarations
			Except: re(`(?i)(\.(example|sample|template|dist|defaults?|schema)$|` + fixtureDirs + `|` +
				`(^|/)\.env\.((example|sample|template|dist|defaults?|schema)\.[^/]+|[^/.]+\.(gpg|asc|age|enc|encrypted|ts))$)`)},
		{ID: "private-key-file", Description: "Private key file", Severity: High,
			Pattern: re(`(^|/)(id_(rsa|dsa|ecdsa|ed25519)|[^/]+\.(pem|key|p12|pfx|jks|keystore|ppk))$`),
			// A .pem file under certs/ or public/ is usually a certificate; if it holds a key, the
			// private-key rule finds that in its text. The other kinds are often binary and nearly
			// always hold a key, so only their own name counts: public.key, cacerts.jks.
			Except: re(`(?i)((public|cert).*\.pem$|(public|cert)[^/]*\.key$|public[^/]*$|cacert[^/]*$|` +
				`(public|cert).*trust[^/]*$|trust[^/]*cert[^/]*$|example|sample|` + fixtureDirs + `)`)},
		{ID: "credentials-file", Description: "Credentials file", Severity: Medium,
			Pattern: re(`(^|/)(\.pypirc|\.netrc|\.git-credentials|\.htpasswd|terraform\.tfstate(\.backup)?|service[-_]?account[^/]*\.json)$`),
			Except:  re(`(?i)` + fixtureDirs)},
	}
}
