# Changelog

## [0.2.2] — 2026-12-21

### Changed
- The GitHub Action is listed as "Leakhound Git Secret Scanner": the previous display name
  was taken on GitHub Marketplace.

## [0.2.1] — 2026-12-21

### Fixed
- The GitHub Action failed on Windows runners (exit code 127): Git Bash there has no `unzip`,
  so the release archive is now extracted with PowerShell. CI now runs the published action on
  Linux and Windows.

## [0.2.0] — 2026-12-21

### Added
- `--format markdown`: a summary table for `$GITHUB_STEP_SUMMARY` or a pull request comment.
- The GitHub Action writes that summary to the job page.
- A moving major tag (`v0`): `uses: shizukaprotect/leakhound@v0` follows the newest 0.x release.

### Changed
- The GitHub Action downloads the release binary for its tag and checks it against
  `SHA256SUMS` instead of compiling, so it starts in seconds and no longer installs Go on the
  runner. At a branch or commit SHA it still builds from source.
- The Action is listed as "leakhound secret scanner".

## [0.1.0] — 2026-12-21

First release.

- `scan` (files), `history` (every commit, each secret reported at the commit that added it)
  and `staged` (pre-commit) modes.
- 97 content rules and 3 file-name rules. GitHub classic and npm tokens are reported only when
  their CRC32 checksum is valid. Provider token formats are declared as data, and each one's
  regex and test sample are generated from the same description.
- Entropy-gated generic rule that skips placeholders, paths, URLs, constant names, UUIDs and
  password hashes. File-name rules ignore test fixture folders. A secret repeated in one file
  is reported once with a count.
- Aho–Corasick keyword prefilter: one pass per line decides which regexes run.
- Text, JSON, SARIF 2.1.0 and GitHub Actions annotation output; secrets always redacted unless
  `--no-redact`.
- `.leakhound.json` config (disable rules, allow paths and values, custom rules), inline
  `leakhound:allow`, and fingerprint baselines.
- `install-hook`, a pre-commit framework hook and a GitHub Action.
- Prebuilt binaries for Linux, macOS and Windows (amd64, arm64) with SHA256SUMS and build
  provenance attestations.
- Fuzz tests for the diff parser, line scanner and glob compiler, run in CI.
