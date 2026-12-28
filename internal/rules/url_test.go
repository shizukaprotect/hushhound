package rules_test

import (
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func TestURLCredentialForms(t *testing.T) {
	pw := td.Rand(41, 18, td.Alnum)
	for _, line := range []string{
		"REDIS_URL=redis://:" + pw + "@cache.internal:6379/0",
		`url = "rediss://:` + pw + `@10.0.0.5:6380"`,
		"Postgres://app:" + pw + "@db.internal/app",
		"HTTPS://bob:" + pw + "@git.internal/x.git",
		"postgres://app:" + pw + "@[2001:db8::10]/app", // an IPv6 literal host
		"redis://:" + pw + "@[::ffff:10.0.0.5]:6379/0",
	} {
		var got []string
		for _, r := range rules.Builtin() {
			if r.ID == "url-credentials" {
				for _, m := range r.FindAll(line, strings.ToLower(line)) {
					got = append(got, m.Secret)
				}
			}
		}
		if len(got) != 1 || got[0] != pw {
			t.Errorf("%q gave %q, want %q", line, got, pw)
		}
	}
	for _, line := range []string{
		"redis://:" + pw + "@localhost:6379",
		"redis://:" + pw + "@redis.example.com",
		"redis://:${REDIS_PASSWORD}@cache.internal",
		"redis://:$REDIS_PASSWORD@cache.internal",
		"redis://:password@cache.internal",
		"redis://:<password>@cache.internal",
		"redis://:6379@cache", // a port, too short for a password
		"Postgres://app:" + pw + "@LOCALHOST/app",
		"redis://:" + pw + "@[::1]:6379", // loopback, in brackets
		"redis://:" + pw + "@[0:0:0:0:0:0:0:1]:6379",
		"cvs://:pserver:anoncvs@cvs.internal:/cvs/src", // the access method and the user
		"see http://::1/ and mail me@host.internal",
	} {
		if got := find(line); len(got) > 0 {
			t.Errorf("false positive %v on %q", got, line)
		}
	}
}
