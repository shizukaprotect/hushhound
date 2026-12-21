# Changelog

## [0.1.0] — 2026-12-21

First release.

- `scan` (files), `history` (every commit, each secret reported at the commit that added it)
  and `staged` (pre-commit) modes.
- 23 content rules and 3 file-name rules. GitHub classic and npm tokens are reported only when
  their CRC32 checksum is valid.
- Entropy-gated generic rule with placeholder filtering.
- Text, JSON, SARIF 2.1.0 and GitHub Actions annotation output; secrets always redacted unless
  `--no-redact`.
- `.leakhound.json` config (disable rules, allow paths and values, custom rules), inline
  `leakhound:allow`, and fingerprint baselines.
- `install-hook`, a pre-commit framework hook and a GitHub Action.
