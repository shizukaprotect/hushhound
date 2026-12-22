package main

import (
	"fmt"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
	"github.com/shizukaprotect/hushhound/internal/verify"
)

// Made-up keys, in test files or not, must not crowd out a real one.
func TestVerifyLimitKeepsTheLikeliestKeys(t *testing.T) {
	var findings []scan.Finding
	jobs := map[int]verify.Job{}
	for i := 0; i < 5000; i++ {
		findings = append(findings, scan.Finding{InTest: true, Severity: rules.Low})
		jobs[i] = verify.Job{RuleID: "github-pat", Key: fmt.Sprint(i % 4000)}
	}
	findings = append(findings, scan.Finding{Severity: rules.High}, scan.Finding{Severity: rules.High})
	jobs[5000] = verify.Job{RuleID: "github-pat", Key: "real"}
	jobs[5001] = verify.Job{RuleID: "gitlab-pat", Key: "other provider"}
	list, left := chooseChecks(findings, jobs)
	if len(list) != maxChecksPerRule+1 || left != 4001-maxChecksPerRule {
		t.Errorf("%d chosen, %d left out", len(list), left)
	}
	if list[0].Key != "real" || list[1].Key != "other provider" {
		t.Errorf("first: %v %v", list[0], list[1])
	}
}
