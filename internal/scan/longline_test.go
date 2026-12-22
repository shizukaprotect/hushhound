package scan_test

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

const base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

func awsID(seed int64) string { return td.J("AKIA", td.Rand(seed, 16, base32)) }

// A line with thousands of findings must take time in proportion to its length. Work that costs
// the length of the line once per finding took minutes for these.
func TestManyFindingsOnOneLine(t *testing.T) {
	header := "-----BEGIN " + "PRIVATE KEY-----"
	for name, piece := range map[string]func(seed int64) string{
		"tokens":      func(n int64) string { return `"` + awsID(n) + `",` },
		"passwords":   func(n int64) string { return `password:"` + td.Rand(n, 20, td.Alnum) + `",` },
		"urls":        func(n int64) string { return "x://u:" + td.Rand(n, 9, td.Alnum) + "@h.io " },
		"base64":      func(n int64) string { return base64.StdEncoding.EncodeToString([]byte(awsID(n)+" q")) + " " },
		"split":       func(n int64) string { k := awsID(n); return `"` + k[:12] + `"+"` + k[12:] + `",` },
		"key headers": func(int64) string { return header + " " },
	} {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			for n := int64(0); b.Len() < 300_000; n++ {
				b.WriteString(piece(n))
			}
			start := time.Now()
			fs, err := scanner(t, nil).ScanReader("x.js", strings.NewReader(b.String()))
			if err != nil || len(fs) == 0 {
				t.Fatalf("%d findings, %v", len(fs), err)
			}
			// well under a second, or a few with the race detector
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("took %v for %d findings", took, len(fs))
			}
		})
	}
}

// Past a number of findings per line, positions are compared instead of values. The results
// must be those of the same pieces on lines of their own.
func TestLongLinesFindTheSame(t *testing.T) {
	var pieces []string
	for n := int64(0); n < 120; n++ {
		k := awsID(1000 + n)
		pieces = append(pieces,
			`şifre_key: "`+awsID(n)+`", `,
			`api_token = "`+td.ChecksumToken("ghp_", n)+`"; `,
			`"`+k[:12]+`" + "`+k[12:]+`", `,
			base64.StdEncoding.EncodeToString([]byte("id "+td.ChecksumToken("gho_", 2000+n)+" q"))+", ",
		)
	}
	s := scanner(t, nil)
	want := map[string]int{}
	for _, p := range pieces {
		fs, _ := s.ScanReader("x.js", strings.NewReader(p))
		for _, f := range fs {
			want[f.RuleID+" "+f.Encoding+" "+f.Secret]++
		}
	}
	line := strings.Join(pieces, "")
	fs, _ := s.ScanReader("x.js", strings.NewReader(line))
	got := map[string]int{}
	runes := []rune(line)
	for _, f := range fs {
		got[f.RuleID+" "+f.Encoding+" "+f.Secret]++
		at := f.Secret
		if f.Encoding == "split" {
			at = at[:12]
		}
		if f.Encoding != "base64" && !strings.HasPrefix(string(runes[f.Column-1:]), at) {
			t.Fatalf("column %d is not where %s is", f.Column, f.RuleID)
		}
	}
	if len(want) != len(pieces) {
		t.Errorf("%d findings on separate lines, want %d", len(want), len(pieces))
	}
	for k := range want {
		if got[k] != 1 {
			t.Errorf("%s: found %d times on the long line", k, got[k])
		}
	}
	for k := range got {
		if want[k] == 0 {
			t.Errorf("%s: only on the long line", k)
		}
	}
}

func TestTwoPrivateKeysOnOneLine(t *testing.T) {
	key := func(seed int64) string {
		return strings.ReplaceAll(pemKey("", td.Rand(seed, 64, td.Alnum), td.Rand(seed+100, 64, td.Alnum)), "\n", `\n`)
	}
	s := scanner(t, nil)
	a, _ := s.ScanReader("k.json", strings.NewReader(`{"a": "`+key(1)+`"}`))
	both, _ := s.ScanReader("k.json", strings.NewReader(`{"a": "`+key(1)+`", "b": "`+key(2)+`"}`))
	if len(a) != 1 || len(both) != 2 {
		t.Fatalf("got %d and %d findings, want 1 and 2", len(a), len(both))
	}
	if out, _ := scan.Filter(both, saved(t, a), rules.Low); len(out) != 1 {
		t.Errorf("want only the second key, got %d findings", len(out))
	}
}
