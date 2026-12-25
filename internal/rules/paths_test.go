package rules_test

import (
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
)

func TestPathRules(t *testing.T) {
	for path, want := range map[string]string{
		".env":                           "dotenv-file",
		".env.local":                     "dotenv-file",
		".env.production.local":          "dotenv-file",
		"app/.env.staging.bak":           "dotenv-file",
		".env.example":                   "",
		".env.production.example":        "",
		".env.example.local":             "",
		".env.production.gpg":            "",
		"src/.env.d.ts":                  "",
		"tests/.env.production.local":    "",
		"docs/.env.a.b.c":                "",
		"client.p12":                     "private-key-file",
		"certs/client.p12":               "private-key-file",
		"certs/client-cert.pfx":          "private-key-file",
		"public/release.keystore":        "private-key-file",
		"certs/server.key":               "private-key-file",
		"certificates/id_ed25519":        "private-key-file",
		"src/truststore.jks":             "private-key-file",
		"server.pem":                     "private-key-file",
		"certs/ca.pem":                   "",
		"public/chain.pem":               "",
		"tls/server-cert.pem":            "",
		"certs/ca.crt":                   "",
		"certs/id_rsa.pub":               "",
		"public.key":                     "",
		"certs/public.key":               "",
		"tls/cert.key":                   "",
		"lib/security/cacerts.jks":       "",
		"certs/truststore.jks":           "",
		"config/trusted-certs.p12":       "",
		"certs/example/client.p12":       "",
		"certs/testdata/client.p12":      "",
		"src/test-fixtures/a/client.p12": "",
	} {
		got := ""
		for _, r := range rules.BuiltinPaths() {
			if r.Pattern.MatchString(path) && !r.Except.MatchString(path) {
				got += r.ID
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}
