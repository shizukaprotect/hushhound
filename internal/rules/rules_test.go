package rules_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func find(line string) []string {
	var ids []string
	lower := strings.ToLower(line)
	for _, r := range rules.Builtin() {
		for range r.FindAll(line, lower) {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

func TestDetects(t *testing.T) {
	A := td.Alnum
	cases := map[string]string{
		"github-pat":              "token = " + td.ChecksumToken("ghp_", 1),
		"npm-token":               "//registry.npmjs.org/:_authToken=" + td.ChecksumToken("npm_", 2),
		"github-fine-grained-pat": td.J("github", "_pat_", td.Rand(3, 22, A), "_", td.Rand(4, 59, A)),
		"github-token":            td.J("gh", "s_", td.Rand(5, 36, A)),
		"gitlab-pat":              td.J("glp", "at-", td.Rand(6, 20, A)),
		"aws-access-key-id":       td.J("AK", "IA", td.Rand(7, 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")),
		"aws-secret-access-key":   `aws_secret_access_key = "` + td.Rand(8, 40, A+"/+") + `"`,
		"google-api-key":          td.J("AI", "za", td.Rand(9, 35, A)),
		"slack-token":             td.J("xo", "xb-", td.Rand(10, 24, "0123456789"), "-", td.Rand(11, 24, A)),
		"stripe-secret-key":       td.J("sk", "_live_", td.Rand(12, 24, A)),
		"openai-api-key":          td.J("sk", "-proj-", td.Rand(13, 48, A)),
		"anthropic-api-key":       td.J("sk", "-ant-api03-", td.Rand(14, 93, A)),
		"sendgrid-api-key":        td.J("S", "G.", td.Rand(15, 22, A), ".", td.Rand(16, 43, A)),
		"telegram-bot-token":      td.J("123456789:A", "A", td.Rand(17, 33, A)),
		"private-key":             td.J("-----BEGIN RSA ", "PRIVATE KEY-----"),
		"jwt":                     td.J("ey", "J", td.Rand(18, 20, A), ".ey", "J", td.Rand(19, 30, A), ".", td.Rand(20, 43, A)),
		"url-credentials":         td.J("postgres://app:", td.Rand(21, 18, A), "@db.internal:5432/app"),
		"generic-secret":          `client_secret: "` + td.Rand(22, 32, A) + `"`,
		"azure-storage-key":       td.J("AccountName=x;Account", "Key=", td.Rand(23, 86, A), "=="),
	}
	for id, line := range cases {
		got := find(line)
		ok := false
		for _, g := range got {
			ok = ok || g == id
		}
		if !ok {
			t.Errorf("%s: not found in %q (got %v)", id, line, got)
		}
	}
}

func TestIgnoresLookalikes(t *testing.T) {
	bad := td.ChecksumToken("ghp_", 30)
	bad = bad[:len(bad)-1] + map[bool]string{true: "A", false: "B"}[bad[len(bad)-1] != 'A']
	lines := []string{
		"token = " + bad, // checksum does not match: made up for a README
		td.J("AK", "IA", "IOSFODNN7", "EXAMPLE"),
		`password = "changeme-please-1234"`,
		`api_key = "${API_KEY}"`,
		`secret: "{{ .Values.secret }}"`,
		`token = os.environ["GITHUB_TOKEN"]`,
		`password: "aaaaaaaaaaaaaaaaaaaa"`,
		"postgres://user:password@localhost/db",
		"Each attribute is identified by `attr_name`, a string.",
		"host = " + td.J("akab", "-", td.Rand(79, 16, "abcdefghijklmnopqrstuvwxyz0123456789"), "-", td.Rand(80, 16, "abcdefghijklmnopqrstuvwxyz0123456789"), ".luna.akamaiapis.net"),
		"org_id = " + td.J("00D", td.Rand(83, 15, td.Alnum)) + " // not a token!",
		"ALTER USER 'app'@'%' PASSWORD EXPIRE INTERVAL 90 DAY;",
		"CREATE USER app WITH PASSWORD '$APP_PASSWORD';",
		"redis://default:" + td.Rand(34, 16, td.Alnum) + "@localhost",
		"amqp://guest:" + td.Rand(35, 16, td.Alnum) + "@127.0.0.1",
		`// "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==" returns ("Aladdin", "open sesame", true).`,
		"https://user:${DB_PASS}@host/db",
		"https://admin:" + td.Rand(36, 16, td.Alnum) + "@api.example.com",
		"postgres://u:" + td.Rand(37, 16, td.Alnum) + "@db.test",
		`description = "This token is used to authenticate the request"`,
		`token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"`,
		`CSRF_HEADER_NAME = "HTTP_X_CSRFTOKEN_CUSTOM"`,
		`password_field = "FORBIDDEN_VALUE2_X"`,
		`password_reset_url = "set-password-confirm"`,
		`secret_template = "custom_admin/password_change_form.html"`,
		`password = "pbkdf2_sha256$600000$` + td.Rand(32, 22, td.Alnum) + `$` + td.Rand(33, 43, td.Alnum) + `"`,
		`session_token = "c4d77c62-6196-4f17-a06b-c462cffae87a"`,
		`"EncapsulationKeySize768": "EncapsulationKeySize768",`,
		`key: 'campaign_2019_spring_q3'`,
		`cache_key = user_profile_v2_settings`,
		`"integrity": "sha512-` + td.Rand(31, 86, td.Alnum) + `=="`,
		strings.Repeat("A", 80) + td.Rand(38, 40, td.Alnum), // zeros in base64 data
	}
	for _, l := range lines {
		if got := find(l); len(got) > 0 {
			t.Errorf("false positive %v on %q", got, l)
		}
	}
}

func TestBase62CRC32(t *testing.T) {
	// zero pads to six digits
	if got := rules.Base62CRC32(""); got != "000000" {
		t.Fatalf("crc32 of empty string is 0, want 000000, got %s", got)
	}
	tok := td.ChecksumToken("ghp_", 40)
	if len(tok) != 40 {
		t.Fatalf("token length %d", len(tok))
	}
}

func TestClassChanges(t *testing.T) {
	if c := rules.ClassChanges(td.Rand(60, 40, td.Alnum)); c < 0.45 {
		t.Errorf("random base62 changes class on %.2f of characters", c)
	}
	if c := rules.ClassChanges(td.Rand(61, 40, "0123456789abcdef")); c < 0.35 {
		t.Errorf("random hex changes class on %.2f of characters", c)
	}
	for _, id := range []string{"EncapsulationKeySize768", "campaign_2019_spring_q3", "userProfileSettings"} {
		if c := rules.ClassChanges(id); c >= 0.3 {
			t.Errorf("%s changes class on %.2f of characters", id, c)
		}
	}
}

func TestEntropy(t *testing.T) {
	if e := rules.Entropy("aaaa"); e != 0 {
		t.Errorf("entropy of a repeated char = %v", e)
	}
	if e := rules.Entropy("abcd"); e != 2 {
		t.Errorf("entropy of 4 distinct chars = %v, want 2", e)
	}
	if !rules.LooksRandom(td.Rand(50, 32, td.Alnum)) {
		t.Error("random base62 should look random")
	}
	if rules.LooksRandom("correcthorsebatterystaple") {
		t.Error("lowercase words should not look random")
	}
	if !rules.LooksRandom(td.Rand(51, 40, "0123456789abcdef")) {
		t.Error("40 hex chars should look random")
	}
}

// Every provider token format is tested from its own description: a generated sample must be
// found in common surroundings, with exactly the token as the secret.
func TestTokenFormats(t *testing.T) {
	seen := map[string]bool{}
	for i, f := range rules.TokenFormats() {
		if seen[f.ID] {
			t.Errorf("duplicate rule id %s", f.ID)
		}
		seen[f.ID] = true
		tok := f.Sample(int64(1000 + i))
		r := f.Rule()
		for _, line := range []string{tok, `KEY="` + tok + `"`, "key: " + tok + " # prod", "export X=" + tok + ";"} {
			m := r.FindAll(line, strings.ToLower(line))
			if len(m) != 1 || m[0].Secret != tok {
				t.Errorf("%s: %q in %q gave %v", f.ID, tok, line, m)
			}
		}
		// glued inside a longer word it is not a token of this format
		if m := r.FindAll("x"+tok, strings.ToLower("x"+tok)); len(m) != 0 && !strings.HasPrefix(tok, "x") {
			t.Errorf("%s: matched inside a longer word", f.ID)
		}
	}
}

func TestRuleIDsUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range rules.Builtin() {
		if seen[r.ID] {
			t.Errorf("duplicate rule id %s", r.ID)
		}
		seen[r.ID] = true
		if len(r.Keywords) == 0 && r.ID != "" {
			t.Errorf("%s has no keywords: its regex would run on every line", r.ID)
		}
	}
	if len(seen) < 200 {
		t.Errorf("only %d rules", len(seen))
	}
}

func TestMoreCoreRules(t *testing.T) {
	A := td.Alnum
	cases := map[string]string{
		"anthropic-admin-key":       td.J("sk-ant-", "admin01-", td.Rand(60, 93, A), "AA"),
		"azure-ad-client-secret":    td.J(`secret="abc1Q`, "~", td.Rand(61, 32, A), `"`),
		"mailchimp-api-key":         td.Rand(62, 32, "0123456789abcdef") + "-us21",
		"teams-webhook":             td.J("https://acme.webhook.office.com/webhookb2/", uuid(63), "@", uuid(64), "/IncomingWebhook/", td.Rand(65, 32, "0123456789abcdef"), "/", uuid(66)),
		"twitter-bearer-token":      strings.Repeat("A", 21) + td.Rand(67, 20, A) + "%2B" + td.Rand(68, 60, A) + "%3D" + td.Rand(69, 20, A),
		"mapbox-secret-token":       td.J("sk.", "eyJ", td.Rand(68, 60, A), ".", td.Rand(69, 22, A)),
		"facebook-access-token":     td.J("EA", "A", td.Rand(70, 120, A)),
		"onepassword-service-token": td.J("ops_", "eyJ", td.Rand(71, 260, A+"_-")),
		"sql-password":              "CREATE USER 'app'@'%' IDENTIFIED BY '" + td.Rand(72, 14, A) + "';",
		"sql-password-quoted":       "ALTER ROLE app PASSWORD '" + td.Rand(73, 14, A) + "';",
		"paseto":                    td.J("v4.", "local.", td.Rand(74, 80, A+"_-")),
		"akamai-edgegrid-token":     "client_token = " + td.J("akab", "-", td.Rand(77, 16, "abcdefghijklmnopqrstuvwxyz0123456789"), "-", td.Rand(78, 16, "abcdefghijklmnopqrstuvwxyz0123456789")),
		"salesforce-access-token":   "SF_TOKEN=" + td.J("00D", td.Rand(81, 15, A), "!", td.Rand(82, 96, A+"._")),
		"nats-nkey-seed":            td.J("SU", "A", td.Rand(75, 55, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")),
		"paserk-secret-key":         td.J("k4.", "secret.", td.Rand(76, 86, A+"_-")),
		"putty-private-key":         td.J("PuTTY-User-", "Key-File-3: ssh-ed25519"),
	}
	for id, line := range cases {
		got := find(line)
		ok := false
		for _, g := range got {
			ok = ok || g == id
		}
		if !ok {
			t.Errorf("%s: not found in %q (got %v)", id, line, got)
		}
	}
}

func uuid(seed int64) string {
	h := td.Rand(seed, 32, "0123456789abcdef")
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// Every keyword-context format is tested from its own declaration: the sample is found with
// exactly its value as the secret, and the value alone, without the provider's name, is not.
func TestContextFormats(t *testing.T) {
	for i, c := range rules.ContextFormats() {
		line, value := c.Sample(int64(2000 + i))
		r := c.Rule()
		if m := r.FindAll(line, strings.ToLower(line)); len(m) != 1 || m[0].Secret != value {
			t.Errorf("%s: %q gave %v", c.ID, line, m)
		}
		for _, other := range []string{
			strings.ToUpper(c.Names[0]) + "_SECRET: '" + value + "'",
			`{"` + c.Names[0] + `_token": "` + value + `"}`,
		} {
			if m := r.FindAll(other, strings.ToLower(other)); len(m) != 1 {
				t.Errorf("%s: not found in %q", c.ID, other)
			}
		}
		if m := r.FindAll(`value = "`+value+`"`, `value = "`+strings.ToLower(value)+`"`); len(m) != 0 {
			t.Errorf("%s: matched without its provider name", c.ID)
		}
	}
}

func TestStructuralRules(t *testing.T) {
	cred := base64.StdEncoding.EncodeToString([]byte("deploy:" + td.Rand(80, 16, td.Alnum)))
	cases := map[string]string{
		"basic-auth-header":     "Authorization: Basic " + cred,
		"bearer-token-header":   `headers = {"Authorization": "Bearer ` + td.Rand(81, 40, td.Alnum) + `"}`,
		"curl-user-password":    "curl -s -u admin:" + td.Rand(82, 14, td.Alnum) + " https://api.example.com",
		"wireguard-private-key": "PrivateKey = " + td.Rand(83, 42, td.Alnum) + "A=",
		"docker-config-auth":    `"auth": "` + cred + `"`,
		"npmrc-auth":            "//registry.example.com/:_authToken=" + td.Rand(84, 36, "0123456789abcdef-"),
		"ntlm-authenticate":     "Proxy-Authorization: NTLM TlRMTVNTUAADAAAA" + td.Rand(85, 120, td.Alnum) + "==",
	}
	// "Basic" and "Bearer" values are found outside an Authorization header too
	for id, line := range map[string]string{
		"basic-auth-header":   `  - Basic ` + cred,
		"bearer-token-header": `"value": "Bearer ` + td.Rand(86, 64, "0123456789abcdef") + `"`,
	} {
		found := false
		for _, g := range find(line) {
			found = found || g == id
		}
		if !found {
			t.Errorf("%s: no match in %q", id, line)
		}
	}
	// NTLM negotiate and challenge messages hold no secret
	for _, line := range []string{"Authorization: NTLM TlRMTVNTUAABAAAA" + td.Rand(87, 60, td.Alnum), "WWW-Authenticate: NTLM TlRMTVNTUAACAAAA" + td.Rand(88, 60, td.Alnum)} {
		if got := find(line); len(got) != 0 {
			t.Errorf("%q: %v", line, got)
		}
	}
	for id, line := range cases {
		got := find(line)
		ok := false
		for _, g := range got {
			ok = ok || g == id
		}
		if !ok {
			t.Errorf("%s: not found in %q (got %v)", id, line, got)
		}
	}
	// base64 that is not user:password is not Basic credentials
	for _, line := range []string{
		"Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(td.Rand(85, 24, td.Alnum))),
		"Authorization: Bearer ${TOKEN}",
		"curl -u user:$PASSWORD https://x",
	} {
		for _, g := range find(line) {
			if g == "basic-auth-header" || g == "bearer-token-header" || g == "curl-user-password" {
				t.Errorf("false positive %s on %q", g, line)
			}
		}
	}
}

func TestMatchLongAgreesWithMatch(t *testing.T) {
	byID := map[string]*rules.Rule{}
	for _, r := range rules.Builtin() {
		byID[r.ID] = r
	}
	stripe := byID["stripe-secret-key"]
	key := td.J("sk", "_live_", td.Rand(7, 32, td.Alnum))
	pad := strings.Repeat("x=1;", 3000) // 12 kB, well past LongLine
	for _, line := range []string{
		pad + `k="` + key + `";` + pad, // far from both ends
		key + pad,                      // at the start
		pad + key,                      // at the end
		pad + strings.Repeat("a", 9000) + key + strings.Repeat("b", 9000), // run that crosses a window edge
	} {
		got, want := stripe.MatchLong(line, strings.ToLower(line)), stripe.Match(line)
		if len(got) != len(want) {
			t.Fatalf("MatchLong found %d, Match %d", len(got), len(want))
		}
		for i := range got {
			if got[i].Secret != want[i].Secret || got[i].Start != want[i].Start {
				t.Errorf("MatchLong %+v, Match %+v", got[i], want[i])
			}
		}
	}
}
