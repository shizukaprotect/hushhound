package rules_test

import (
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

// One in 64 base64url tokens ends in a dash.
func TestTokensEndingInADash(t *testing.T) {
	A := td.Alnum
	byID := map[string]*rules.Rule{}
	for _, r := range rules.Builtin() {
		byID[r.ID] = r
	}
	fixed := map[string]string{
		"google-api-key":     td.J("AI", "za", td.Rand(101, 34, A)),
		"sendgrid-api-key":   td.J("S", "G.", td.Rand(102, 22, A), ".", td.Rand(103, 42, A)),
		"telegram-bot-token": td.J("123456789:A", "A", td.Rand(104, 32, A)),
	}
	open := map[string]string{ // no fixed length: a missing dash would be a wrong token
		"gitlab-pat":     td.J("glp", "at-", td.Rand(105, 19, A)),
		"openai-api-key": td.J("sk", "-proj-", td.Rand(106, 48, A)),
	}
	check := func(id, line, want string) {
		t.Helper()
		m := byID[id].FindAll(line, strings.ToLower(line))
		if want == "" && len(m) != 0 || want != "" && (len(m) != 1 || m[0].Secret != want) {
			t.Errorf("%s: %q gave %v, want %q", id, line, m, want)
		}
	}
	for _, set := range []map[string]string{fixed, open} {
		for id, body := range set {
			for _, tok := range []string{body + "-", body + "7"} {
				for _, line := range []string{tok, `k = "` + tok + `"`, "k: " + tok + " # prod", "k=" + tok + ";"} {
					check(id, line, tok)
				}
			}
		}
	}
	for id, body := range fixed {
		check(id, body+"7-old", body+"7") // part of a file name, say
		check(id, body+"7x", "")          // longer than such a token is
		check(id, body+"-x", "")
		line := body + "-," + body + "7" // one separator is enough for two tokens
		if m := byID[id].FindAll(line, strings.ToLower(line)); len(m) != 2 {
			t.Errorf("%s: %q gave %v, want both", id, line, m)
		}
	}
}
