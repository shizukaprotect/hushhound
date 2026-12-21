<div align="center">

# 🐾 leakhound

**Find API keys, tokens, private keys and `.env` files before they leak.**<br>
In your files, in every commit of your git history, and in the commit you are about to make.

[![CI](https://github.com/shizukaprotect/leakhound/actions/workflows/ci.yml/badge.svg)](https://github.com/shizukaprotect/leakhound/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/shizukaprotect/leakhound?color=cf222e)](https://github.com/shizukaprotect/leakhound/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/shizukaprotect/leakhound.svg)](https://pkg.go.dev/github.com/shizukaprotect/leakhound)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[![Download](https://img.shields.io/badge/⬇_Download-binaries-cf222e?style=for-the-badge)](https://github.com/shizukaprotect/leakhound/releases/latest)
[![GitHub Action](https://img.shields.io/badge/▶_Use_in-GitHub_Actions-2088ff?style=for-the-badge&logo=githubactions&logoColor=white)](#-github-action)
[![Pre-commit](https://img.shields.io/badge/🛡_Add-pre--commit_hook-2ea44f?style=for-the-badge)](#-pre-commit-hook)
[![Benchmark](https://img.shields.io/badge/⚡_3–6×_faster-than_gitleaks_and_trufflehog-6e40c9?style=for-the-badge)](#-compared-with-gitleaks-and-trufflehog)

<img src="docs/demo.gif" alt="leakhound finds a token in git history that a later commit removed, then blocks a commit that adds a .env file" width="820">

</div>

<table>
<tr>
<td width="33%" valign="top">

### 🔍 222 rules
GitHub, AWS, Google, OpenAI, Anthropic, Stripe, Slack and 200+ more formats, private keys, passwords in URLs and headers, risky files.

</td>
<td width="33%" valign="top">

### 🎯 Few false alarms
GitHub and npm tokens are checked against their CRC32 checksum. Placeholders, UUIDs and hashes are skipped.

</td>
<td width="33%" valign="top">

### ⚡ Fast
One pass per line picks the rules that can match. 3× faster than gitleaks, 6× faster than trufflehog.

</td>
</tr>
<tr>
<td valign="top">

### 🕰 Whole history
Finds secrets that a later commit "deleted", and names the commit, author and date that added them.

</td>
<td valign="top">

### 🔒 Safe by default
Secrets are redacted in every report. Nothing leaves your machine. Untrusted repos cannot run code.

</td>
<td valign="top">

### 📦 One binary
No dependencies. CLI, pre-commit hook and GitHub Action. Linux, macOS and Windows.

</td>
</tr>
</table>

## 🚀 Quick start

```sh
go install github.com/shizukaprotect/leakhound@latest

leakhound scan            # the files you have now
leakhound history         # every commit, including deleted secrets
leakhound install-hook    # block secrets in future commits
```

```console
$ leakhound history
HIGH settings.py:4:17  GitHub personal access token (classic)
    secret:      ghp_****** (40 chars)
    rule:        github-pat
    commit:      76d2f8dcc800ee02a483e4b4f120535a63fbf656 (Ada, 2026-12-21T14:44:46+03:00)
    fingerprint: 6bb2686d58d8dbc3065050fb

1 finding(s): 1 high, 0 medium, 0 low
```

Exit codes: `0` clean · `1` secrets found · `2` error.

## 📥 Install

| | Linux | macOS | Windows |
| --- | :---: | :---: | :---: |
| **amd64** | [⬇ tar.gz](https://github.com/shizukaprotect/leakhound/releases/download/v0.3.0/leakhound_0.3.0_linux_amd64.tar.gz) | [⬇ tar.gz](https://github.com/shizukaprotect/leakhound/releases/download/v0.3.0/leakhound_0.3.0_darwin_amd64.tar.gz) | [⬇ zip](https://github.com/shizukaprotect/leakhound/releases/download/v0.3.0/leakhound_0.3.0_windows_amd64.zip) |
| **arm64** | [⬇ tar.gz](https://github.com/shizukaprotect/leakhound/releases/download/v0.3.0/leakhound_0.3.0_linux_arm64.tar.gz) | [⬇ tar.gz](https://github.com/shizukaprotect/leakhound/releases/download/v0.3.0/leakhound_0.3.0_darwin_arm64.tar.gz) | [⬇ zip](https://github.com/shizukaprotect/leakhound/releases/download/v0.3.0/leakhound_0.3.0_windows_arm64.zip) |

Or with Go 1.22+: `go install github.com/shizukaprotect/leakhound@latest`. The `history` and
`staged` commands also need `git`.

<details>
<summary><b>Install from the terminal, with checksum verification</b></summary>

**Linux**

```sh
VERSION=0.3.0
ARCHIVE=leakhound_${VERSION}_linux_amd64       # or linux_arm64
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v${VERSION}/${ARCHIVE}.tar.gz"
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v${VERSION}/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "${ARCHIVE}.tar.gz"
sudo install "${ARCHIVE}/leakhound" /usr/local/bin/
```

**macOS**

```sh
VERSION=0.3.0
ARCHIVE=leakhound_${VERSION}_darwin_arm64      # or darwin_amd64 on Intel
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v${VERSION}/${ARCHIVE}.tar.gz"
curl -sSLO "https://github.com/shizukaprotect/leakhound/releases/download/v${VERSION}/SHA256SUMS"
shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf "${ARCHIVE}.tar.gz"
sudo install "${ARCHIVE}/leakhound" /usr/local/bin/
```

**Windows** (PowerShell)

```powershell
$Version = "0.3.0"
$Archive = "leakhound_${Version}_windows_amd64"   # or windows_arm64
Invoke-WebRequest "https://github.com/shizukaprotect/leakhound/releases/download/v$Version/$Archive.zip" -OutFile "$Archive.zip"
(Get-FileHash "$Archive.zip" -Algorithm SHA256).Hash   # compare with the line in SHA256SUMS
Expand-Archive "$Archive.zip" -DestinationPath .
& ".\$Archive\leakhound.exe" version
```

**Build provenance:** every release file is attested by this repository's release workflow.

```sh
gh attestation verify leakhound_0.3.0_linux_amd64.tar.gz --repo shizukaprotect/leakhound
```

</details>

## 🧰 Commands

| Command | What it scans |
| --- | --- |
| `leakhound scan [path]` | Files in a directory. In a git repo: tracked files plus untracked ones that are not ignored |
| `leakhound history [path] [revisions]` | Lines added by every commit, or only the given revisions |
| `leakhound staged [path]` | What `git commit` is about to record (the pre-commit hook runs this) |
| `leakhound install-hook [path]` | Installs a git pre-commit hook |
| `leakhound rules` | Lists every rule with its severity |

```sh
leakhound scan --no-git ~/projects                     # any folder, git or not
leakhound history . main~50..main                      # only the last 50 commits of main
leakhound scan --min-severity high --format json       # machine-readable, high only
leakhound history --format sarif --output leaks.sarif  # for GitHub code scanning
```

<details>
<summary><b>All flags</b> (flags go before the path)</summary>

| Flag | Effect |
| --- | --- |
| `--format text\|json\|sarif\|github\|markdown` | Report format. `sarif` feeds GitHub code scanning, `github` prints Actions annotations, `markdown` a summary table |
| `--output FILE` | Write the report to a file instead of the terminal |
| `--min-severity low\|medium\|high` | Hide findings below this severity |
| `--baseline FILE` | Ignore findings recorded in a baseline |
| `--write-baseline FILE` | Record all current findings in a baseline and exit `0` |
| `--config FILE` | Use this config file (default: `.leakhound.json` in the scanned path) |
| `--exit-zero` | Report findings but exit `0` |
| `--no-redact` | Show secrets in full. Only on your own machine, never in CI logs |
| `--no-git` | `scan` only: walk the directory instead of asking git which files to scan |
| `--no-color` | Plain text output (also when `NO_COLOR` is set) |

</details>

## 🛡 Pre-commit hook

```sh
leakhound install-hook
```

The hook scans only the lines being committed, in milliseconds, and never replaces a hook it
did not install.

<details>
<summary><b>What a blocked commit looks like</b></summary>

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

</details>

<details>
<summary><b>Using the pre-commit framework instead</b></summary>

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/shizukaprotect/leakhound
    rev: v0.3.0
    hooks:
      - id: leakhound
```

</details>

## ▶ GitHub Action

[![Marketplace](https://img.shields.io/badge/GitHub_Marketplace-Leakhound_Git_Secret_Scanner-2088ff?style=flat-square&logo=github)](https://github.com/marketplace/actions/leakhound-git-secret-scanner)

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

Findings appear as **annotations** on the pull request, as a **summary table** on the job page,
and, with the SARIF upload, as alerts in the **Security** tab.

<details>
<summary><b>Inputs, outputs and pinning</b></summary>

| Input | Default | Meaning |
| --- | --- | --- |
| `mode` | `scan` | `scan` for the checked-out files, `history` for every commit |
| `path` | `.` | Directory to scan |
| `sarif-file` | `leakhound.sarif` | Where to write the SARIF report; empty to skip |
| `fail-on-findings` | `true` | Fail the step when secrets are found |
| `args` | | Extra flags, e.g. `--min-severity high --baseline .leakhound-baseline.json` |

Output: `findings`, the number of findings.

At a release tag the action downloads that release's binary and checks it against
`SHA256SUMS`, so it starts in seconds. `@v0` follows the newest 0.x release, `@v0.3.0` stays on
one version, and a commit SHA (the strongest pin) builds from source with `actions/setup-go`.

</details>

## ⚙️ Configuration

Silence one line with a comment:

```python
TEST_KEY = "AKIAIOSFODNN7EXAMPLE"  # leakhound:allow
```

<details>
<summary><b><code>.leakhound.json</code> reference</b></summary>

Put it in the repository root. Every field is optional; an unknown field is an error, so a
typo cannot silently switch a setting off.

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
| `rules` | Your own rules. `regex` is required; `group` picks the capture group holding the secret; lowercase `keywords` make the rule fast; `"entropy": true` also requires a random-looking value |
| `max_file_size` | Skip larger files, in bytes (default 5 MiB) |

</details>

<details>
<summary><b>Baseline for an existing repository</b></summary>

Record findings you have already dealt with (rotated keys, test fixtures) and fail only on
new secrets. The baseline stores fingerprints, never the secrets.

```sh
leakhound history --write-baseline .leakhound-baseline.json
git add .leakhound-baseline.json
leakhound history --baseline .leakhound-baseline.json
```

</details>

## 🔍 Rules

**219 content rules and 3 file-name rules.** Run `leakhound rules` for the full list.

| | Covers |
| :---: | --- |
| 🐙 | GitHub (classic tokens **checksum verified**), GitLab (personal, deploy, runner, trigger, feed, OAuth, agent, SCIM) |
| 📦 | npm (**checksum verified**), PyPI, RubyGems, Clojars, Docker Hub, JFrog Artifactory |
| ☁️ | AWS, Google, Azure, Entra ID, Alibaba, DigitalOcean, Heroku, Fly.io, Cloudflare, Databricks, Supabase, PlanetScale |
| 🏗 | HashiCorp Vault, Terraform Cloud, Pulumi, Doppler, 1Password, age |
| 🤖 | OpenAI, Anthropic, Hugging Face, Perplexity, Groq, Replicate, xAI |
| 💳 | Stripe, Shopify, Square, Shippo, Duffel, EasyPost |
| 💬 | Slack, Discord, Teams, Telegram, Twilio, SendGrid, Brevo, Mailchimp |
| 🛠 | Grafana, Sentry, New Relic, Dynatrace, Postman, Linear, Notion, Airtable, Figma, Typeform, Sourcegraph, Atlassian, Bitbucket, Buildkite, CircleCI, PostHog |
| 🧠 | Google OAuth, OpenRouter, LangSmith, Langfuse, Pinecone, Neon, Render, Netlify, Tailscale, Amazon Bedrock |
| 🏷 | 75 services whose keys have no prefix, matched next to the service's name: Asana, Algolia, Datadog, Dropbox, Twitch, Twitter, Zendesk, Plaid, Mailgun and more |
| 🔑 | PEM, PuTTY and WireGuard private keys, JWTs, passwords in URLs, `Authorization: Basic/Bearer` headers, `curl -u`, Docker and npm config credentials, high-entropy `secret = "..."` values |
| 📄 | `.env`, `id_rsa`, `*.pem`, `*.p12`, keystores, `.netrc`, `.git-credentials`, `terraform.tfstate` |

<details>
<summary><b>How false alarms are kept down</b></summary>

- GitHub and npm tokens end with a CRC32 checksum; a token with a wrong checksum is made up and
  is not reported.
- The generic rule needs a secret-looking name **and** a random-looking value, and skips
  placeholders (`${API_KEY}`, `{{ .Values.key }}`, `changeme`), paths, URLs, `CONSTANT_NAMES`,
  UUIDs and password hashes.
- AWS's documented example key and Stripe test keys are ignored; file-name rules skip test
  fixture folders.
- A secret repeated in one file is reported once, with a count.

</details>

## ⚡ Compared with gitleaks and trufflehog

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/benchmark-dark.svg">
  <img src="docs/benchmark-light.svg" alt="Scan time in seconds on seven codebases: leakhound 7.5 s, gitleaks 22.5 s, trufflehog 48.3 s in total" width="820">
</picture>

| | leakhound | gitleaks | trufflehog |
| --- | :---: | :---: | :---: |
| Total scan time, 8 codebases (45,319 files) | **7.5 s** | 22.5 s | 48.3 s |
| Findings on code with no real secrets | 95 | 207 | **75** |
| Planted secrets found (of 36) | **36** | 34 | 23 |
| Rules / detectors | 222 | ~220 | **~900** |
| Checks if a key is live (needs network) | ❌ | ❌ | ✅ |
| Redaction by default · file-name rules · checksum-verified tokens | ✅ | ❌ | ❌ |
| Years of real-world use | ❌ | ✅ | ✅ |

<details>
<summary><b>Per-codebase results and how to read them</b></summary>

All three tools scanned the same directories (`leakhound scan --no-git`, `gitleaks dir`,
`trufflehog filesystem --no-verification`) on one machine (2 cores, Intel Xeon 2.1 GHz),
best of three runs. Findings count each distinct secret once per file, for every tool.

| Codebase | Files | leakhound | gitleaks | trufflehog | leakhound findings | gitleaks findings | trufflehog findings |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Go 1.24 stdlib | 10,703 | 1.45 s | 4.57 s | 12.91 s | 16 | 81 | 20 |
| django | 7,109 | 0.77 s | 3.84 s | 6.30 s | 4 | 8 | 13 |
| react | 7,353 | 0.78 s | 2.56 s | 6.75 s | 2 | 3 | 3 |
| terraform | 5,677 | 0.76 s | 2.97 s | 4.33 s | 9 | 65 | 10 |
| express | 216 | 0.04 s | 0.61 s | 2.84 s | 0 | 0 | 0 |
| fastapi *(held out)* | 3,305 | 1.86 s | 2.31 s | 4.94 s | 23 | 21 | 2 |
| ansible *(held out)* | 5,885 | 0.56 s | 2.56 s | 4.44 s | 13 | 10 | 19 |
| rails *(held out)* | 5,071 | 1.32 s | 3.09 s | 5.75 s | 28 | 19 | 8 |

- These repositories contain no real secrets, so nearly every finding from any tool is test
  data or a false alarm.
- leakhound's filters were tuned on the first five codebases. On the three **held out** ones
  it reports more than gitleaks, mostly passwords in test URLs.
- trufflehog ran without verification, because verification calls each provider's API. Its
  detectors also check structure (a private key must parse, a JWT must decode), which the
  random values in the 36-secret test set do not satisfy, so its 23 understates it.
  leakhound's author wrote that test set.
- Adding 122 rules in 0.3.0 left leakhound's findings on these codebases unchanged.

**Choose leakhound** for speed, low noise without network access and redaction by default.
**Choose gitleaks** for a long track record. **Choose trufflehog** when you want each finding
checked against the provider's API. Running two of them is cheap.

</details>

## 🔧 How it works

<details>
<summary><b>Files, history, matching and testing</b></summary>

- **Files:** in a git repository, `git ls-files` lists what to scan; elsewhere the directory is
  walked, skipping `node_modules`, `.venv` and similar folders. Binary files and files over
  5 MiB are skipped, symlinks are not followed, and files are scanned in parallel.
- **History and staged changes:** leakhound reads `git log -p` and `git diff --cached` and
  scans only added lines. Git runs with external diff drivers and textconv switched off, so an
  untrusted repository cannot make leakhound run anything.
- **Matching:** one Aho–Corasick pass over a line finds which rule keywords occur, and only
  those rules' regular expressions run. Go's RE2 engine runs in linear time.
- **Rules as data:** a provider token format is declared once (prefix, alphabet, length); its
  regex and its test sample are both generated from that declaration.
- **Testing:** fake secrets are built at run time, so the repository never contains a
  real-looking one. Fuzz tests for the diff parser, line scanner and glob compiler run in CI.

leakhound is a safety net, not a guarantee: a secret in an unknown format, split across lines
or encoded can get through.

</details>

## 🚨 Found a secret?

> [!IMPORTANT]
> **Revoke or rotate it at the provider first.** Deleting the line, or even rewriting git
> history, does not make it safe: it may already be in forks, clones, CI logs and caches, and
> bots scan public repositories within minutes.

---

<div align="center">

[📖 Contributing](CONTRIBUTING.md) · [🔐 Security policy](SECURITY.md) · [📝 Changelog](CHANGELOG.md) · [⚖️ MIT License](LICENSE) · [Notice](NOTICE)

If leakhound caught something for you, a ⭐ helps others find it.

</div>
