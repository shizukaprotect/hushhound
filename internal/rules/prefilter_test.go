package rules_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/shizukaprotect/leakhound/internal/rules"
)

// The automaton must pick exactly the rules a substring search would.
func TestPrefilterMatchesNaive(t *testing.T) {
	rs := rules.Builtin()
	rs = append(rs, &rules.Rule{ID: "nokw", Regex: regexp.MustCompile("x")})
	p := rules.NewPrefilter(rs)
	seen := make([]bool, len(rs))
	lines := []string{"", "nothing here", "token = ghp_abc", "aws secret", "xoxb-1 and sk_live_ and ghp_",
		"ghghghp_", "SK.EYJ sk.eyj", "GHP_ABC", "Token = XOXB-1", "a://b", "q~", "-us1", "pat", strings.Repeat("a", 30)}
	for _, l := range lines {
		lower := strings.ToLower(l)
		var want []string
		for _, r := range rs {
			hit := len(r.Keywords) == 0
			for _, k := range r.Keywords {
				hit = hit || strings.Contains(lower, k)
			}
			if hit {
				want = append(want, r.ID)
			}
		}
		var got []string
		for _, r := range p.Candidates(l, seen) { // mixed case in, same answer
			got = append(got, r.ID)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q:\n got  %v\n want %v", l, got, want)
		}
	}
}
