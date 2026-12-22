package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"

	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/safefile"
)

// Baseline lists fingerprints of findings that are known and accepted (or already rotated),
// so an existing repository can adopt hushhound and fail only on new secrets. It stores
// fingerprints, from which no secret can be recovered: see assignFingerprints.
type Baseline struct {
	Version      int      `json:"version"`
	Fingerprints []string `json:"fingerprints"`
}

const maxBaselineSize = 32 << 20 // a million findings

// LoadBaseline reads a baseline file.
func LoadBaseline(path string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// a baseline is usually read from the scanned repository, which could have a link to an
	// endless file in its place
	data, err := io.ReadAll(io.LimitReader(f, maxBaselineSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBaselineSize {
		return nil, fmt.Errorf("%s: larger than %d MiB, which no baseline is", path, maxBaselineSize>>20)
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if b.Version == 1 {
		return nil, fmt.Errorf("%s: this baseline was written by hushhound 0.14 or older, whose fingerprints are hashes of the secrets themselves and can be reversed for weak passwords; write a new one with --write-baseline and delete this one from the repository", path)
	}
	if b.Version == 2 {
		return nil, fmt.Errorf("%s: this baseline was written by hushhound 0.15.0, whose fingerprints could hide a new secret next to a known one; review the current findings and write a new one with --write-baseline", path)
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
	return safefile.Write(path, false, func(w io.Writer) error {
		_, err := w.Write(append(data, '\n'))
		return err
	})
}

// Filter drops findings the baseline covers. min is the lowest severity being reported.
//
// A finding identified by its place, not its value, is covered only if every finding in that
// place is. If there are more than the baseline knows, one of them is new but there is no
// telling which, so all are reported; unsure counts those the baseline would have covered.
func Filter(findings []Finding, baseline map[string]bool, min rules.Severity) (left []Finding, unsure int) {
	if len(baseline) == 0 {
		return findings, 0
	}
	short := map[*[]peer]bool{} // places with more findings than the baseline knows
	for _, f := range findings {
		if _, done := short[f.peers]; done || f.peers == nil {
			continue
		}
		short[f.peers] = slices.ContainsFunc(*f.peers, func(p peer) bool {
			return !baseline[p.fingerprint] && p.severity.Rank() >= min.Rank()
		})
	}
	left = findings[:0]
	for _, f := range findings {
		if !baseline[f.Fingerprint] {
			left = append(left, f)
			continue
		}
		if f.peers != nil && short[f.peers] {
			left = append(left, f)
			unsure++
		}
	}
	return left, unsure
}
