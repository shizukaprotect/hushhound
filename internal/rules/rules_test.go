package rules_test

import (
	"strings"
	"testing"

	"github.com/shizukaprotect/leakhound/internal/rules"
	td "github.com/shizukaprotect/leakhound/internal/testdata"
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
		"https://user:${DB_PASS}@host/db",
		`description = "This token is used to authenticate the request"`,
		`token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"`,
		`"integrity": "sha512-` + td.Rand(31, 86, td.Alnum) + `=="`,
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
