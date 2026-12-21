package ml

import "testing"

func TestSecretName(t *testing.T) {
	for name, want := range map[string]bool{
		"DB_PASSWORD": true, "apiKey": true, "x-auth-token": true, "mySecret": true, "sessionId": true,
		"pass": true, "AWS_SECRET_ACCESS_KEY": true, "privateKey": true, "SIG": true,
		"compass": false, "passive": false, "passenger_ship": false, "monkey": false, "author": false,
		"passes": false, "keyboard": false, "pinned": false, "hash": false, "client_id": false,
		"MagicCookieValue": false, "example_password": false, "fakeToken": false,
	} {
		if got := secretName(name); got != want {
			t.Errorf("secretName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestCandidatesSkipChecksums(t *testing.T) {
	for _, line := range []string{`key = "sha256:6f1c0d3b9a"`, `password = "pbkdf2_sha256$600000$abc$def"`, `password: "$2b$12$abcdefghijk"`} {
		if c := Candidates(line); len(c) != 0 {
			t.Errorf("hash taken as a candidate: %+v", c)
		}
	}
	if c := Candidates(`key = "sha256:6f1c0d3b9a"`); len(c) != 0 {
		t.Errorf("checksum taken as a candidate: %+v", c)
	}
	if !SkipFile("sub/uv.lock") || SkipFile("app/settings.py") {
		t.Error("SkipFile")
	}
}

func TestCandidateKinds(t *testing.T) {
	for line, kind := range map[string]string{
		`password = "hunter2hunter2"`:      "assign",
		`<apiKey>abc123def456</apiKey>`:    "xml",
		`curl --token abcd1234efgh`:        "flag",
		`client.setSecret("abcd1234efgh")`: "call",
	} {
		cs := Candidates(line)
		if len(cs) == 0 || cs[0].Kind != kind {
			t.Fatalf("%q: got %+v, want a %s candidate", line, cs, kind)
		}
		if n := len(Features(cs[0], line, "a/config.yml")); n != len(FeatureNames) {
			t.Fatalf("Features returned %d values, FeatureNames has %d", n, len(FeatureNames))
		}
		if !HasKeyword(line) {
			t.Errorf("HasKeyword(%q) = false", line)
		}
	}
}

func TestBuiltinModelLoads(t *testing.T) {
	m, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Trees) == 0 || m.Threshold <= 0 || m.Medium < m.Threshold {
		t.Fatalf("model: %d trees, thresholds %v/%v", len(m.Trees), m.Threshold, m.Medium)
	}
}

func TestParseRejectsOtherFeatures(t *testing.T) {
	if _, err := Parse([]byte(`{"features":["a"],"trees":[]}`)); err == nil {
		t.Fatal("a model trained on other features loaded")
	}
}

func TestCandidateParsing(t *testing.T) {
	for line, want := range map[string]string{
		`if password == "abcdef":`:             "",
		`user.password = "vr00m"`:              "vr00m",
		`config['api_key'] = 'abcd1234'`:       "abcd1234",
		`  password: "s3cr3t!!", email: x`:     "s3cr3t!!",
		`export DB_PASSWORD=hunter22`:          "hunter22",
		`"token" => 'zzzz9999',`:               "zzzz9999",
		`keyboard = "qwerty123"`:               "",
		`std::key_type x`:                      "",
		`setApiKey(variableName)`:              "",
		`mysql -u root --password=r00tpass db`: "r00tpass",
		`<add key="ClientSecret" value="x"/>`:  "",
	} {
		cs := Candidates(line)
		got := ""
		if len(cs) > 0 {
			got = cs[0].Value
		}
		if got != want {
			t.Errorf("Candidates(%q) = %q, want %q", line, got, want)
		}
	}
}

func FuzzCandidates(f *testing.F) {
	for _, s := range []string{`password = "hunter2hunter2"`, `<add key="DbPassword" value="Pa55word" />`, `--token=abcd`, `key=`, `<key>`, `setKey("`} {
		f.Add(s)
	}
	m, err := Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, line string) {
		for _, c := range Candidates(line) {
			if c.Start < 0 || c.Start+len(c.Value) > len(line) || line[c.Start:c.Start+len(c.Value)] != c.Value {
				t.Fatalf("candidate %+v does not point into %q", c, line)
			}
			if p := m.Score(Features(c, line, "x.go")); p < 0 || p > 1 {
				t.Fatalf("score %v", p)
			}
		}
	})
}
