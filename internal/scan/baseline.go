package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// Baseline lists fingerprints of findings that are known and accepted (or already rotated),
// so an existing repository can adopt hushhound and fail only on new secrets. It stores
// fingerprints, which say where a finding is (rule, file, the name it is assigned to) and
// nothing about the secret.
type Baseline struct {
	Version      int      `json:"version"`
	Fingerprints []string `json:"fingerprints"`
}

// LoadBaseline reads a baseline file.
func LoadBaseline(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if b.Version == 1 {
		return nil, fmt.Errorf("%s: this baseline was written by hushhound 0.14 or older, whose fingerprints are hashes of the secrets themselves and can be reversed for weak passwords; write a new one with --write-baseline and delete this one from the repository", path)
	}
	if b.Version != FingerprintVersion {
		return nil, fmt.Errorf("%s: unsupported baseline version %d", path, b.Version)
	}
	set := make(map[string]bool, len(b.Fingerprints))
	for _, f := range b.Fingerprints {
		set[f] = true
	}
	return set, nil
}

// WriteBaseline writes the fingerprints of findings to path.
func WriteBaseline(path string, findings []Finding) error {
	seen := map[string]bool{}
	b := Baseline{Version: FingerprintVersion, Fingerprints: []string{}}
	for _, f := range findings {
		if !seen[f.Fingerprint] {
			seen[f.Fingerprint] = true
			b.Fingerprints = append(b.Fingerprints, f.Fingerprint)
		}
	}
	sort.Strings(b.Fingerprints)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Filter drops findings whose fingerprint is in the baseline.
func Filter(findings []Finding, baseline map[string]bool) []Finding {
	if len(baseline) == 0 {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if !baseline[f.Fingerprint] {
			out = append(out, f)
		}
	}
	return out
}
