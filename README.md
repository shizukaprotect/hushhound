# leakhound

[![ci](https://github.com/shizukaprotect/leakhound/actions/workflows/ci.yml/badge.svg)](https://github.com/shizukaprotect/leakhound/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/shizukaprotect/leakhound.svg)](https://pkg.go.dev/github.com/shizukaprotect/leakhound)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Find API keys, tokens, private keys and `.env` files before they leak**: in your working tree,
in every commit of your git history, and in the changes you are about to commit.

One static binary, no dependencies beyond the Go standard library, no network access, no
telemetry. Secrets are redacted in every report.

![leakhound finding a token in git history and blocking a commit](docs/demo.gif)

*The working tree is clean, but `history` finds the token a cleanup commit "removed", and the
pre-commit hook stops a `.env` file from going in.*

## Contents

- [Install](#install)
- [Use](#use)
- [Pre-commit hook](#pre-commit-hook)
- [GitHub Action](#github-action)
- [What it detects](#what-it-detects)
- [Compared with gitleaks](#compared-with-gitleaks)
- [Configuration](#configuration)
- [Adopting it in an existing repository](#adopting-it-in-an-existing-repository)
- [Found a secret? Rotate it first](#found-a-secret-rotate-it-first)
- [How it works](#how-it-works)

## Install

**Prebuilt binary** (Linux, macOS, Windows; amd64 and arm64) from the
[latest release](https://github.com/shizukaprotect/leakhound/releases/latest):

```sh
# Linux / macOS: pick your OS and architecture
V=0.1.0; OS=linux; ARCH=amd64
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v$V/leakhound_${V}_${OS}_${ARCH}.tar.gz"
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v$V/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar xzf "leakhound_${V}_${OS}_${ARCH}.tar.gz" && sudo mv "leakhound_${V}_${OS}_${ARCH}/leakhound" /usr/local/bin/
```

Every release file has a [build provenance attestation](https://docs.github.com/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds):
`gh attestation verify <file> --repo shizukaprotect/leakhound` proves it was built by this
repository's release workflow from the tagged commit.

**With Go** (1.22 or newer):

```sh
go install github.com/shizukaprotect/leakhound@latest
```

`git` must be on the `PATH` for the history and staged modes.

## Use

```sh
leakhound scan                 # files in the current directory (tracked + untracked, not ignored)
leakhound scan --no-git ~/src  # walk a directory without asking git
leakhound history              # every commit on every branch and tag
leakhound history . main~50..main   # only a range of commits
leakhound staged               # what `git commit` is about to record
leakhound rules                # list the rules
```

Flags go before the path:

| Flag | Meaning |
| --- | --- |
| `--format text\|json\|sarif\|github` | Report format. `sarif` is for GitHub code scanning, `github` prints Actions annotations |
| `--output FILE` | Write the report to a file |
| `--min-severity low\|medium\|high` | Hide findings below this level |
| `--baseline FILE` / `--write-baseline FILE` | Accept known findings, fail only on new ones ([below](#adopting-it-in-an-existing-repository)) |
| `--config FILE` | Config file (default: `.leakhound.json` in the scanned directory) |
| `--exit-zero` | Report but never fail |
| `--no-redact` | Print secrets in full, for triage on your own machine only |

Exit codes: `0` nothing found, `1` secrets found, `2` error.

`history` reports each secret once, at the oldest commit that added it, with its author and
date: that is the commit you need to look at, even if the secret was deleted later.

## Pre-commit hook

Block a commit that adds a secret:

```sh
leakhound install-hook        # writes .git/hooks/pre-commit (never replaces someone else's hook)
```

Or with the [pre-commit](https://pre-commit.com) framework:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/shizukaprotect/leakhound
    rev: v0.1.0   # or a commit SHA
    hooks:
      - id: leakhound
```

The hook scans only the lines you are adding, so it takes milliseconds. A blocked commit tells
you which file and line; to let a false positive through, see [Configuration](#configuration).

## GitHub Action

```yaml
name: secrets
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # only for the SARIF upload
jobs:
  leakhound:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0              # full history for mode: history
      - uses: shizukaprotect/leakhound@v0.1.0
        with:
          mode: history               # or scan (default): only the checked-out files
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: leakhound.sarif
```

Findings appear as annotations on the pull request's files and, with the SARIF upload, in the
repository's Security tab. Inputs: `mode`, `path`, `sarif-file`, `fail-on-findings` (default
`true`), `args` (extra flags such as `--baseline .leakhound-baseline.json`). The action builds
leakhound from its own source with `actions/setup-go`.

## What it detects

97 content rules and 3 file-name rules (`leakhound rules` lists them all). The main groups:

| Rule | Severity | What |
| --- | --- | --- |
| `github-pat` | high | GitHub classic tokens (`ghp_`), **CRC32 checksum verified** |
| `github-fine-grained-pat` | high | GitHub fine-grained tokens (`github_pat_`) |
| `github-token` | high | GitHub OAuth, app and refresh tokens (`gho_`, `ghu_`, `ghs_`, `ghr_`) |
| `npm-token` | high | npm tokens (`npm_`), **CRC32 checksum verified** |
| `gitlab-pat` | high | GitLab personal access tokens |
| `aws-access-key-id`, `aws-secret-access-key` | high | AWS key pairs (AWS's documented example key is ignored) |
| `google-api-key` | high | Google API keys |
| `openai-api-key`, `anthropic-api-key` | high | OpenAI and Anthropic API keys |
| `stripe-secret-key` | high | Stripe live secret and restricted keys (test keys are ignored) |
| `slack-token`, `slack-webhook`, `discord-webhook` | high / medium | Chat tokens and webhook URLs |
| `sendgrid-api-key`, `twilio-api-key`, `telegram-bot-token`, `pypi-token`, `azure-storage-key` | high | Service keys |
| 64 provider token formats | high | GitLab (deploy, runner, trigger, feed, OAuth, agent, SCIM), DigitalOcean, Heroku, Fly.io, Vault, Terraform Cloud, Pulumi, Doppler, PlanetScale, Supabase, Databricks, Cloudflare, Alibaba, Docker Hub, RubyGems, Clojars, Artifactory, Grafana, Sentry, New Relic, Dynatrace, Postman, Linear, Notion, Airtable, Figma, Hugging Face, Perplexity, Groq, Replicate, xAI, Shopify, Square, Stripe webhooks, Brevo, Slack app tokens, age and 1Password keys, and more |
| `azure-ad-client-secret`, `mailchimp-api-key`, `teams-webhook`, `twitter-bearer-token`, `mapbox-secret-token`, `facebook-access-token`, `sentry-org-token`, `putty-private-key` | high / medium | Formats without a plain prefix |
| `private-key` | high | PEM private keys (RSA, EC, DSA, OpenSSH, PGP) |
| `jwt` | medium | JSON Web Tokens |
| `url-credentials` | high | Passwords in connection URLs (`postgres://user:pass@host`) |
| `generic-secret` | medium | A random-looking value assigned to a name like `secret`, `token`, `password`, `api_key` |
| `dotenv-file` | medium | A committed `.env` file (`.env.example` and similar are fine) |
| `private-key-file` | high | `id_rsa`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, keystores |
| `credentials-file` | medium | `.netrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `terraform.tfstate`, service account JSON |

**Low noise by design.** GitHub and npm put a CRC32 checksum in the last six characters of
their tokens, so leakhound reports only tokens whose checksum is valid: example tokens in
documentation are skipped. The generic rule needs a secret-looking name *and* a value that
passes an entropy test, and skips placeholders (`${API_KEY}`, `{{ .Values.x }}`, `changeme`,
`os.environ[...]`), paths, URLs, `CONSTANT_NAMES`, UUIDs and password hashes. File-name rules
ignore test fixture folders. The same secret repeated in one file is reported once, with a count.

## Compared with gitleaks

[gitleaks](https://github.com/gitleaks/gitleaks) is the established tool here, and a good one.
Measured on the same machine (2 cores, Intel Xeon 2.1 GHz) with gitleaks 8.30.1, both scanning
the directory (`leakhound scan --no-git`, `gitleaks dir`), best of five runs. Findings count
each distinct secret once per file, for both tools:

| Codebase | Files | leakhound | gitleaks | leakhound findings | gitleaks findings |
| --- | ---: | ---: | ---: | ---: | ---: |
| Go 1.24 stdlib | 10,703 | 1.42 s | 3.82 s | 14 | 81 |
| django | 7,109 | 0.67 s | 2.81 s | 4 | 8 |
| react | 7,353 | 0.61 s | 2.17 s | 2 | 3 |
| terraform | 5,677 | 0.45 s | 1.93 s | 9 | 65 |
| express | 216 | 0.02 s | 0.51 s | 0 | 0 |
| fastapi (held out) | 3,305 | 1.20 s | 1.45 s | 23 | 21 |
| ansible (held out) | 5,885 | 0.41 s | 1.69 s | 13 | 10 |
| rails (held out) | 5,071 | 0.96 s | 2.42 s | 28 | 19 |
| **Total** | 45,319 | **5.8 s** | **16.8 s** | **93** | **207** |

How to read this honestly:

- These repositories hold no real secrets, so nearly every finding from either tool is test
  data or a false positive. Fewer is better, but neither tool is "right".
- leakhound's filters were tuned after looking at its findings on the first five codebases.
  The three marked *held out* were not used for tuning: there leakhound reports somewhat
  **more** than gitleaks, mostly passwords in URLs and random values in tests, which gitleaks
  has no rule for or does not flag.
- On 36 secrets planted in realistic files (one per format, covering formats both tools
  support), leakhound found 36 and gitleaks 34: gitleaks missed a Telegram bot token and a
  password in a `postgres://` URL. That corpus was written by leakhound's author.
- gitleaks has about 220 rules, many of them keyword-based ("`asana` near 32 characters"), so it
  covers services leakhound does not. It is also mature: years of real-world use, `.gitleaksignore`,
  report templates, and a large community.

**Choose leakhound** for speed, checksum-verified tokens, redaction by default, file-name rules
(`.env`, `id_rsa`, `tfstate`), and one dependency-free binary. **Choose gitleaks** for the
broadest rule set and a long track record. Running both costs little.

## Configuration

Mark a line as fine with a comment anywhere on it:

```python
TEST_KEY = "AKIA..."  # leakhound:allow
```

Or put a `.leakhound.json` at the root of the repository (unknown fields are an error, so a
typo cannot silently turn a setting off):

```json
{
  "disable": ["jwt"],
  "allow": {
    "paths": ["docs/", "**/testdata/**", "*.min.js"],
    "regexes": ["^sk-test-"]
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

`allow.paths` takes gitignore-style globs. `keywords` (lowercase) make a custom rule fast:
the regex only runs on lines containing one of them. `"entropy": true` adds the randomness test.

## Adopting it in an existing repository

An old repository may already have findings you have dealt with (rotated keys, test fixtures).
Record them once and fail only on new ones:

```sh
leakhound history --write-baseline .leakhound-baseline.json
git add .leakhound-baseline.json
leakhound history --baseline .leakhound-baseline.json   # in CI
```

The baseline holds a fingerprint per finding (a truncated SHA-256 of the rule and the value),
never the secret.

## Found a secret? Rotate it first

Deleting the line, or even rewriting history, does not make a leaked secret safe: it may
already be in forks, clones, CI logs or caches, and bots scrape public repositories within
minutes. **Revoke or rotate the credential at its provider first**, then remove it from the
code, then decide whether rewriting history is worth it.

## How it works

- **Files:** inside a git work tree, `git ls-files` lists tracked and untracked-but-not-ignored
  files; elsewhere the directory is walked, skipping `node_modules`, `.venv` and the like.
  Binary files (a NUL byte in the first 8 KiB) and files over 5 MiB are skipped. Symlinks are
  not followed. Files are scanned in parallel.
- **History and staged:** leakhound reads `git log -p` / `git diff --cached` and scans only
  added lines. Git runs with external diff drivers and textconv turned off, so scanning an
  untrusted repository runs nothing configured in it.
- **Rules:** every rule has lowercase keywords. One Aho–Corasick pass over each line finds
  which keywords occur, and only those rules' regular expressions run, so most lines cost one
  table lookup per byte. Go's `regexp` is RE2: linear time, no catastrophic backtracking on
  hostile input. Provider token formats are written as data (prefix + alphabet + length); the
  regex and a test sample are generated from the same description.
- **Tested against hostile input:** fuzz tests cover the git diff parser, the line scanner and
  glob compilation, and run in CI on every push.
- **Reports:** secrets are redacted to their first four characters before any output is
  written. Fingerprints let baselines and SARIF track a finding without storing the value.

leakhound is a safety net, not a guarantee: a secret in an unknown format with low entropy,
split across lines, or encoded will get through. See [SECURITY.md](SECURITY.md) for reporting
a problem in leakhound itself.

## License

[MIT](LICENSE)
