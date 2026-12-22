package rules_test

import (
	"encoding/base64"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func TestUnguessable(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	for _, v := range []string{
		"Summer2026!", "S3cr3tP4ssw0rdF0rPr0d2026!!", "MyD4t4b4s3Xy9Kq2Lm7Zp4Rt8", "correct-Horse-battery-Staple-9",
		b64([]byte("admin:Summer2026!!")), b64([]byte("deploy:Kx9-kedi-Balkon-77")), "abcdefabcdef",
		td.Rand(1, 16, td.Alnum),
		// lengths of an MD5, SHA-1 or SHA-2: may be the hash of a password
		td.Rand(2, 32, "0123456789abcdef"), td.Rand(3, 40, "0123456789abcdef"),
		td.Rand(4, 64, "0123456789abcdef"), td.Rand(5, 128, "0123456789abcdef"),
	} {
		if rules.Unguessable(v) {
			t.Errorf("%q may have been chosen by a person", v)
		}
	}
	// generated values may be doubted now and then, but not as a rule
	alnum, hex := 0, 0
	for seed := int64(1); seed <= 200; seed++ {
		if rules.Unguessable(td.Rand(seed, 32, td.Alnum)) {
			alnum++
		}
		if rules.Unguessable(td.Rand(seed, 48, "0123456789abcdef")) {
			hex++
		}
	}
	if alnum < 180 || hex < 190 {
		t.Errorf("recognized %d of 200 random strings and %d of 200 hex strings", alnum, hex)
	}
}

// A format with little randomness must not get a fingerprint that can be reversed.
func TestGeneratedNeedsEnoughRandomness(t *testing.T) {
	want := map[string]bool{
		"github-pat": true, "aws-access-key-id": true, "gitlab-deploy-token": true,
		"sidekiq-pro-url": false, "flutterwave-encryption-key": false,
		"url-credentials": false, "generic-secret": false, "basic-auth-header": false, "private-key": false,
	}
	for _, r := range rules.Builtin() {
		if w, ok := want[r.ID]; ok {
			delete(want, r.ID)
			if r.Generated != w {
				t.Errorf("%s: Generated = %v, want %v", r.ID, r.Generated, w)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("rules not found: %v", want)
	}
}
