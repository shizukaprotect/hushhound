<h1 align="center">leakhound</h1>

<p align="center">
  <strong>Find API keys, tokens, private keys and <code>.env</code> files before they leak.</strong><br>
  In your files, in every commit of your git history, and in the commit you are about to make.
</p>

<p align="center">
  <a href="https://github.com/shizukaprotect/leakhound/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/shizukaprotect/leakhound/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/shizukaprotect/leakhound/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/shizukaprotect/leakhound"></a>
  <a href="https://pkg.go.dev/github.com/shizukaprotect/leakhound"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/shizukaprotect/leakhound.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
</p>

<p align="center">
  <img src="docs/demo.gif" alt="leakhound finds a token in git history that a later commit removed, then blocks a commit that adds a .env file" width="820">
</p>

- **97 rules** for GitHub, AWS, OpenAI, Anthropic, Stripe, Slack and 60 more providers, plus
  private keys, passwords in URLs, high-entropy values and risky files (`.env`, `id_rsa`, `tfstate`).
- **Few false alarms:** GitHub and npm tokens are checked against their built-in CRC32 checksum,
  and placeholders, paths, UUIDs and password hashes are filtered out.
- **Fast:** one pass per line picks which rules can match; about 3× faster than gitleaks
  ([benchmark](#compared-with-gitleaks)).
- **Safe by default:** secrets are redacted in every report, nothing is sent anywhere, and
  scanning an untrusted repository runs nothing from its git configuration.
- **One binary, no dependencies:** works as a CLI, a pre-commit hook and a GitHub Action.

## Contents

1. [Quick start](#quick-start)
2. [Install](#install)
3. [Commands](#commands)
4. [Pre-commit hook](#pre-commit-hook)
5. [GitHub Action](#github-action)
6. [Configuration](#configuration)
7. [Rules](#rules)
8. [Compared with gitleaks](#compared-with-gitleaks)
9. [How it works](#how-it-works)
10. [Found a secret?](#found-a-secret)

## Quick start

```sh
go install github.com/shizukaprotect/leakhound@latest

cd your-project
leakhound scan            # the files you have now
leakhound history         # every commit, including deleted secrets
leakhound install-hook    # block secrets in future commits
```

A finding names the file, line and rule, and shows only the start of the secret:

```console
$ leakhound history
HIGH settings.py:4:17  GitHub personal access token (classic)
    secret:      ghp_****** (40 chars)
    rule:        github-pat
    commit:      76d2f8dcc800ee02a483e4b4f120535a63fbf656 (Ada, 2026-12-21T14:44:46+03:00)
    fingerprint: 6bb2686d58d8dbc3065050fb

1 finding(s): 1 high, 0 medium, 0 low
```

Exit codes: `0` nothing found, `1` secrets found, `2` error.

## Install

### Prebuilt binary

Download the archive for your system from the
[latest release](https://github.com/shizukaprotect/leakhound/releases/latest)
(Linux, macOS and Windows, each for amd64 and arm64), check it, and put `leakhound` on your `PATH`.

**Linux**

```sh
VERSION=0.2.1
ARCHIVE=leakhound_${VERSION}_linux_amd64       # or linux_arm64
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v${VERSION}/${ARCHIVE}.tar.gz"
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v${VERSION}/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "${ARCHIVE}.tar.gz"
sudo install "${ARCHIVE}/leakhound" /usr/local/bin/
```

**macOS**

```sh
VERSION=0.2.1
ARCHIVE=leakhound_${VERSION}_darwin_arm64      # or darwin_amd64 on Intel
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v${VERSION}/${ARCHIVE}.tar.gz"
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v${VERSION}/SHA256SUMS"
shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf "${ARCHIVE}.tar.gz"
sudo install "${ARCHIVE}/leakhound" /usr/local/bin/
```

**Windows** (PowerShell)

```powershell
$Version = "0.2.1"
$Archive = "leakhound_${Version}_windows_amd64"   # or windows_arm64
Invoke-WebRequest "https://github.com/shizukaprotect/leakhound/releases/download/v$Version/$Archive.zip" -OutFile "$Archive.zip"
(Get-FileHash "$Archive.zip" -Algorithm SHA256).Hash   # compare with the line in SHA256SUMS
Expand-Archive "$Archive.zip" -DestinationPath .
& ".\$Archive\leakhound.exe" version
```

Every release file also has a
[build provenance attestation](https://docs.github.com/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds),
which proves it was built by this repository's release workflow from the tagged commit:

```sh
gh attestation verify leakhound_0.2.1_linux_amd64.tar.gz --repo shizukaprotect/leakhound
```

### With Go

```sh
go install github.com/shizukaprotect/leakhound@latest    # Go 1.22 or newer
```

The `history` and `staged` commands also need `git` on your `PATH`.

## Commands

| Command | Scans |
| --- | --- |
| `leakhound scan [path]` | Files in a directory (default `.`). In a git repository: tracked files plus untracked ones that are not ignored |
| `leakhound history [path] [revisions]` | Lines added by every commit on every branch and tag, or only the given revisions |
| `leakhound staged [path]` | What `git commit` is about to record. The pre-commit hook runs this |
| `leakhound install-hook [path]` | Installs a git pre-commit hook that runs `leakhound staged` |
| `leakhound rules` | Lists every rule with its severity |
| `leakhound version` | Prints the version |

`history` reports each secret once, at the oldest commit that added it, with its author and
date: that is the commit to look at, even if a later commit deleted the secret.

Flags go **before** the path:

| Flag | Effect |
| --- | --- |
| `--format text\|json\|sarif\|github\|markdown` | Report format. `sarif` feeds GitHub code scanning, `github` prints Actions annotations, `markdown` a summary table |
| `--output FILE` | Write the report to a file instead of the terminal |
| `--min-severity low\|medium\|high` | Hide findings below this severity |
| `--baseline FILE` | Ignore findings recorded in a baseline ([see below](#baseline-for-an-existing-repository)) |
| `--write-baseline FILE` | Record all current findings in a baseline and exit `0` |
| `--config FILE` | Use this config file (default: `.leakhound.json` in the scanned path) |
| `--exit-zero` | Report findings but exit `0` |
| `--no-redact` | Show secrets in full. Only on your own machine, never in CI logs |
| `--no-git` | `scan` only: walk the directory instead of asking git which files to scan |
| `--no-color` | Plain text output (also when the `NO_COLOR` variable is set) |

Examples:

```sh
leakhound scan --no-git ~/projects                     # any folder, git or not
leakhound history . main~50..main                      # only the last 50 commits of main
leakhound scan --min-severity high --format json       # machine-readable, high only
leakhound history --format sarif --output leaks.sarif  # for GitHub code scanning
```

## Pre-commit hook

Install leakhound's own hook in a repository:

```sh
leakhound install-hook
```

It writes `.git/hooks/pre-commit` and refuses to replace a hook it did not install. The hook
scans only the lines being committed, so it takes milliseconds:

```console
$ git add .env
$ git commit -m "add database url"
MEDIUM .env  .env file (usually holds secrets)
    rule:        dotenv-file
    fingerprint: b706a7117ce22f4b45fab6a7

HIGH .env:1:30  Password in a connection URL
    secret:      NqVw****** (18 chars)
    rule:        url-credentials
    fingerprint: 079f0beea259f802a4cfca13

2 finding(s): 1 high, 1 medium, 0 low

leakhound: commit blocked. Remove the secret, or if it is not one, add "leakhound:allow" to the line
or list it in .leakhound.json. To skip the check once: git commit --no-verify
```

Or, with the [pre-commit](https://pre-commit.com) framework, add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/shizukaprotect/leakhound
    rev: v0.2.1
    hooks:
      - id: leakhound
```

## GitHub Action

Add `.github/workflows/secrets.yml`:

```yaml
name: secrets

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write          # only needed for the SARIF upload

jobs:
  leakhound:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0          # full history, needed for mode: history

      - uses: shizukaprotect/leakhound@v0
        with:
          mode: history

      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: leakhound.sarif
```

Each finding becomes an annotation on its file and line in the pull request, a row in the
job's summary table, and, with the SARIF upload, an alert in the repository's **Security** tab.

| Input | Default | Meaning |
| --- | --- | --- |
| `mode` | `scan` | `scan` for the checked-out files, `history` for every commit |
| `path` | `.` | Directory to scan |
| `sarif-file` | `leakhound.sarif` | Where to write the SARIF report; empty to skip |
| `fail-on-findings` | `true` | Fail the step when secrets are found |
| `args` | | Extra flags, e.g. `--min-severity high --baseline .leakhound-baseline.json` |

The output `findings` holds the number of findings.

At a release tag the action downloads that release's binary and checks it against
`SHA256SUMS`, so it starts in seconds. `@v0` follows the newest 0.x release; `@v0.2.1` stays
on one version. Pinned to a commit SHA, the strongest option, it builds from source with
`actions/setup-go`.

## Configuration

### Allow one line

Add `leakhound:allow` anywhere on the line, usually in a comment:

```python
TEST_KEY = "AKIAIOSFODNN7EXAMPLE"  # leakhound:allow
```

### `.leakhound.json`

Put a `.leakhound.json` in the root of the repository. Every field is optional, and an unknown
field is an error, so a typo cannot silently switch a setting off.

```json
{
  "disable": ["jwt"],
  "allow": {
    "paths": ["docs/", "**/testdata/**", "*.min.js"],
    "regexes": ["^sk_test_"]
  },
  "rules": [
    {
      "id": "acme-api-key",
      "description": "ACME internal API key",
      "severity": "high",
      "regex": "\\b(acme_[a-z0-9]{32})\\b",
      "group": 1,
      "keywords": ["acme_"]
    }
  ],
  "max_file_size": 5242880
}
```

| Field | Meaning |
| --- | --- |
| `disable` | Rule IDs to switch off (see `leakhound rules`) |
| `allow.paths` | Files to skip, as gitignore-style globs |
| `allow.regexes` | Drop a finding when the secret matches one of these |
| `rules` | Your own rules. `regex` is required; `group` picks the capture group holding the secret; `keywords` (lowercase) make the rule fast, because its regex only runs on lines containing one of them; `"entropy": true` also requires a random-looking value |
| `max_file_size` | Skip larger files, in bytes (default 5 MiB) |

### Baseline for an existing repository

An older repository may have findings you have already dealt with: rotated keys, test
fixtures. Record them once, commit the baseline, and fail only on new secrets:

```sh
leakhound history --write-baseline .leakhound-baseline.json
git add .leakhound-baseline.json
leakhound history --baseline .leakhound-baseline.json
```

The baseline stores a fingerprint per finding (a truncated SHA-256 of the rule and the value),
never the secret itself.

## Rules

97 content rules and 3 file-name rules. `leakhound rules` prints the full list.

| Group | Rules |
| --- | --- |
| Source hosting | GitHub classic (`ghp_`, **checksum verified**), fine-grained, OAuth, app and refresh tokens; GitLab personal, deploy, runner, trigger, feed, OAuth, agent and SCIM tokens |
| Package registries | npm (**checksum verified**), PyPI, RubyGems, Clojars, Docker Hub, JFrog Artifactory |
| Cloud | AWS key pairs, Google API keys, Azure storage keys, Entra ID client secrets, Alibaba, DigitalOcean, Heroku, Fly.io, Cloudflare, Databricks, Supabase, PlanetScale |
| Infrastructure | HashiCorp Vault, Terraform Cloud, Pulumi, Doppler, 1Password, age keys |
| AI | OpenAI, Anthropic, Hugging Face, Perplexity, Groq, Replicate, xAI |
| Payments and commerce | Stripe live keys and webhook secrets, Shopify, Square, Shippo, Duffel, EasyPost |
| Messaging | Slack tokens and webhooks, Discord and Teams webhooks, Telegram, Twilio, SendGrid, Brevo, Mailchimp |
| Developer tools | Grafana, Sentry, New Relic, Dynatrace, Postman, Linear, Notion, Airtable, Figma, Typeform, Sourcegraph, and more |
| Keys and credentials | PEM and PuTTY private keys, JWTs, passwords in connection URLs (`postgres://user:pass@host`) |
| Generic | A random-looking value assigned to a name like `secret`, `token`, `password` or `api_key` |
| Files | `.env` (not `.env.example`), `id_rsa`, `*.pem`, `*.key`, `*.p12`, keystores, `.netrc`, `.git-credentials`, `terraform.tfstate`, service account JSON |

How leakhound keeps false alarms down:

- GitHub and npm end their tokens with a CRC32 checksum. A token whose checksum is wrong is
  made up, for example in documentation, and is not reported.
- The generic rule needs a secret-looking name **and** a value that passes an entropy test.
  It skips placeholders (`${API_KEY}`, `{{ .Values.key }}`, `changeme`), paths, URLs,
  `CONSTANT_NAMES`, UUIDs and password hashes.
- AWS's documented example key and Stripe test keys are ignored; file-name rules skip test
  fixture folders.
- A secret repeated in one file is reported once, with a count.

## Compared with gitleaks

[gitleaks](https://github.com/gitleaks/gitleaks) is the established tool in this space, and a
good one. Both tools scanned the same directories (`leakhound scan --no-git` and `gitleaks dir`)
on one machine (2 cores, Intel Xeon 2.1 GHz), with gitleaks 8.30.1, best of five runs.
Findings count each distinct secret once per file, for both tools.

| Codebase | Files | leakhound time | gitleaks time | leakhound findings | gitleaks findings |
| --- | ---: | ---: | ---: | ---: | ---: |
| Go 1.24 stdlib | 10,703 | 1.42 s | 3.82 s | 14 | 81 |
| django | 7,109 | 0.67 s | 2.81 s | 4 | 8 |
| react | 7,353 | 0.61 s | 2.17 s | 2 | 3 |
| terraform | 5,677 | 0.45 s | 1.93 s | 9 | 65 |
| express | 216 | 0.02 s | 0.51 s | 0 | 0 |
| fastapi *(held out)* | 3,305 | 1.20 s | 1.45 s | 23 | 21 |
| ansible *(held out)* | 5,885 | 0.41 s | 1.69 s | 13 | 10 |
| rails *(held out)* | 5,071 | 0.96 s | 2.42 s | 28 | 19 |
| **Total** | **45,319** | **5.8 s** | **16.8 s** | **93** | **207** |

How to read it:

- These repositories contain no real secrets, so nearly every finding from either tool is test
  data or a false alarm.
- leakhound's filters were tuned on the first five codebases. On the three **held out** ones,
  not used for tuning, leakhound reports somewhat more than gitleaks, mostly passwords in test
  URLs, which gitleaks has no rule for.
- On 36 secrets planted in realistic files, one per format both tools support, leakhound found
  36 and gitleaks 34 (it missed a Telegram bot token and a password in a `postgres://` URL).
  leakhound's author wrote that test set.
- gitleaks has about 220 rules, many of them keyword-based, and years of real-world use.

**Choose leakhound** for speed, checksum-verified tokens, redaction by default and file-name
rules. **Choose gitleaks** for the widest rule set and a long track record. Running both is cheap.

## How it works

- **Files:** in a git repository, `git ls-files` lists what to scan; elsewhere the directory is
  walked, skipping `node_modules`, `.venv` and similar folders. Binary files and files over
  5 MiB are skipped, symlinks are not followed, and files are scanned in parallel.
- **History and staged changes:** leakhound reads `git log -p` and `git diff --cached` and
  scans only added lines. Git runs with external diff drivers and textconv switched off, so an
  untrusted repository cannot make leakhound run anything.
- **Matching:** each rule has keywords. One Aho–Corasick pass over a line finds which keywords
  occur, and only those rules' regular expressions run. Go's RE2 engine runs in linear time,
  so hostile input cannot cause catastrophic backtracking.
- **Rules as data:** a provider token format is declared once (prefix, alphabet, length); its
  regex and its test sample are both generated from that declaration.
- **Testing:** unit tests build fake secrets at run time, so the repository never contains a
  real-looking one. Fuzz tests for the diff parser, line scanner and glob compiler run in CI.

leakhound is a safety net, not a guarantee: a secret in an unknown format, split across lines
or encoded can get through.

## Found a secret?

**Revoke or rotate it at the provider first.** Deleting the line, or even rewriting git
history, does not make it safe: it may already be in forks, clones, CI logs and caches, and
bots scan public repositories within minutes. Then remove it from the code, and only then
decide whether rewriting history is worth it.

## Contributing and security

- [CONTRIBUTING.md](CONTRIBUTING.md): building, testing and adding a rule.
- [SECURITY.md](SECURITY.md): reporting a vulnerability in leakhound privately.
- [CHANGELOG.md](CHANGELOG.md): what changed in each release.

## License

[MIT](LICENSE)
