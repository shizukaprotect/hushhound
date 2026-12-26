<p align="center">
  <img src="docs/banner.svg" alt="hushhound, a dog on a scent trail: secret scanner for code and git history. 254 rules plus a machine-learning classifier, finds 2.1 times as many secrets as gitleaks, no dependencies." width="100%">
</p>

<p align="center"><b>English</b> · <a href="README.tr.md">Türkçe</a></p>

<p align="center">
  <b>Find API keys, tokens, private keys and <code>.env</code> files before they leak:</b><br>
  in your files, in every commit of your git history, and in the commit you are about to make.<br>
  <a href="https://shizukaprotect.github.io/hushhound/"><b>shizukaprotect.github.io/hushhound</b></a>
</p>

<p align="center">
  <a href="https://github.com/shizukaprotect/hushhound/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/shizukaprotect/hushhound/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/shizukaprotect/hushhound/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/shizukaprotect/hushhound?color=e5534b"></a>
  <a href="https://pkg.go.dev/github.com/shizukaprotect/hushhound"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/shizukaprotect/hushhound.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
</p>

<p align="center">
  <a href="https://github.com/shizukaprotect/hushhound/releases/latest"><img alt="Download binaries" src="https://img.shields.io/badge/Download-binaries-e5534b?style=for-the-badge&logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9IndoaXRlIiBzdHJva2Utd2lkdGg9IjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIgPjxwYXRoIGQ9Ik0xMiAxNVYzIiAvPjxwYXRoIGQ9Ik0yMSAxNXY0YTIgMiAwIDAgMS0yIDJINWEyIDIgMCAwIDEtMi0ydi00IiAvPjxwYXRoIGQ9Im03IDEwIDUgNSA1LTUiIC8+PC9zdmc+"></a>
  <a href="#github-action"><img alt="Use in GitHub Actions" src="https://img.shields.io/badge/Use_in-GitHub_Actions-2088ff?style=for-the-badge&logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9IndoaXRlIiBzdHJva2Utd2lkdGg9IjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIgPjxyZWN0IHdpZHRoPSI4IiBoZWlnaHQ9IjgiIHg9IjMiIHk9IjMiIHJ4PSIyIiAvPjxwYXRoIGQ9Ik03IDExdjRhMiAyIDAgMCAwIDIgMmg0IiAvPjxyZWN0IHdpZHRoPSI4IiBoZWlnaHQ9IjgiIHg9IjEzIiB5PSIxMyIgcng9IjIiIC8+PC9zdmc+"></a>
  <a href="#pre-commit-hook"><img alt="Add a pre-commit hook" src="https://img.shields.io/badge/Add-pre--commit_hook-2da44e?style=for-the-badge&logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9IndoaXRlIiBzdHJva2Utd2lkdGg9IjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIgPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTIiIHI9IjMiIC8+PGxpbmUgeDE9IjMiIHgyPSI5IiB5MT0iMTIiIHkyPSIxMiIgLz48bGluZSB4MT0iMTUiIHgyPSIyMSIgeTE9IjEyIiB5Mj0iMTIiIC8+PC9zdmc+"></a>
  <a href="#benchmark"><img alt="Benchmark" src="https://img.shields.io/badge/4–9×_faster-than_gitleaks_and_trufflehog-8250df?style=for-the-badge&logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9IndoaXRlIiBzdHJva2Utd2lkdGg9IjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIgPjxwYXRoIGQ9Ik0xNS45MTQgNGExLjUgMS41IDAgMCAwLTIuNDc0LTEuNTYxbC05IDlBMS41IDEuNSAwIDAgMCA1LjUgMTRoNC4wMDJhLjUuNSAwIDAgMSAuNDcxLjY2Nkw4LjA4NiAyMGExLjUgMS41IDAgMCAwIDIuNDc1IDEuNTZsOS05QTEuNSAxLjUgMCAwIDAgMTguNSAxMGgtMy45OTdhLjUuNSAwIDAgMS0uNDcyLS42Njd6IiAvPjwvc3ZnPg=="></a>
</p>

<p align="center">
  <img src="docs/demo.gif" alt="hushhound finds a token in git history that a later commit removed, then blocks a commit that adds a .env file" width="100%">
</p>

## Why hushhound

- <img src="docs/icons/rules.svg" width="18" height="18" alt=""> **254 rules.** GitHub, AWS, Google, OpenAI, Anthropic, Stripe, Slack and 230+ more formats, private keys, passwords in URLs and headers, risky files.
- <img src="docs/icons/brain.svg" width="18" height="18" alt=""> **Finds what no pattern describes.** A small built-in classifier, trained on Samsung's labeled [CredData](#independent-samsung-creddata), judges values next to names like `password` or `apiKey`. On repositories it never saw it finds 2.1× as many credentials as the best of gitleaks, trufflehog, Nosey Parker and Kingfisher, at gitleaks' precision; 2.8× in audit mode.
- <img src="docs/icons/target.svg" width="18" height="18" alt=""> **Few false alarms.** Checksum-verified tokens, placeholder and hash filters, and findings in test files marked `low`.
- <img src="docs/icons/zap.svg" width="18" height="18" alt=""> **Fast.** One pass per line picks the rules that can match: 4× faster than gitleaks and 9× faster than trufflehog, classifier included.
- <img src="docs/icons/key.svg" width="18" height="18" alt=""> **Sees through hiding.** Decodes base64 (Kubernetes secrets, CI variables), joins `"ghp_abc" + "def"` across lines, and opens zip, jar, tar, gzip and `docker save` images.
- <img src="docs/icons/check.svg" width="18" height="18" alt=""> **Knows what is live.** `--verify` asks 21 providers (GitHub, AWS, Slack, Stripe, OpenAI, Anthropic, npm, …) whether a key still works, with one read-only request each. Off by default.
- <img src="docs/icons/history.svg" width="18" height="18" alt=""> **Whole history.** Finds secrets that a later commit "deleted", with the commit, author and date that added them.
- <img src="docs/icons/shield.svg" width="18" height="18" alt=""> **Safe by default.** Secrets are redacted in every report, nothing leaves your machine unless you ask for `--verify`, and an untrusted repository cannot make it run code.
- <img src="docs/icons/package.svg" width="18" height="18" alt=""> **One binary.** No dependencies. CLI, pre-commit hook and GitHub Action, on Linux, macOS and Windows.

## Quick start

```sh
go install github.com/shizukaprotect/hushhound@latest

hushhound scan            # the files you have now
hushhound history         # every commit, including deleted secrets
hushhound install-hook    # block secrets in future commits
```

```console
$ hushhound history
HIGH settings.py:4:17  GitHub personal access token (classic)
    secret:      ghp_****** (40 chars)
    rule:        github-pat
    commit:      a5fc5a7fec24f785c3debdbb27c8cdf0a49c27bc (Ada, 2026-12-21T14:44:46+03:00)
    fingerprint: 6eeda82b0b2fedf62dc79127

1 finding(s): 1 high, 0 medium, 0 low
```

Exit codes: `0` clean, `1` secrets found, `2` error.

## Install

| System | 64-bit Intel / AMD | 64-bit ARM |
| --- | --- | --- |
| Linux | [tar.gz](https://github.com/shizukaprotect/hushhound/releases/download/v0.18.2/hushhound_0.18.2_linux_amd64.tar.gz) | [tar.gz](https://github.com/shizukaprotect/hushhound/releases/download/v0.18.2/hushhound_0.18.2_linux_arm64.tar.gz) |
| macOS | [tar.gz](https://github.com/shizukaprotect/hushhound/releases/download/v0.18.2/hushhound_0.18.2_darwin_amd64.tar.gz) | [tar.gz](https://github.com/shizukaprotect/hushhound/releases/download/v0.18.2/hushhound_0.18.2_darwin_arm64.tar.gz) |
| Windows | [zip](https://github.com/shizukaprotect/hushhound/releases/download/v0.18.2/hushhound_0.18.2_windows_amd64.zip) | [zip](https://github.com/shizukaprotect/hushhound/releases/download/v0.18.2/hushhound_0.18.2_windows_arm64.zip) |

**Homebrew** (macOS, Linux):

```sh
brew tap shizukaprotect/hushhound https://github.com/shizukaprotect/hushhound
brew install hushhound
```

**Scoop** (Windows):

```powershell
scoop bucket add hushhound https://github.com/shizukaprotect/hushhound
scoop install hushhound
```

**Go** 1.22+: `go install github.com/shizukaprotect/hushhound@latest`. The `history` and
`staged` commands also need `git`.

**Docker** (Linux amd64 and arm64, git included):

```sh
docker run --rm -v "$PWD:/repo" ghcr.io/shizukaprotect/hushhound history
```

<details>
<summary><b>Install from the terminal, with checksum verification</b></summary>

**Linux**

```sh
VERSION=0.18.2
ARCHIVE=hushhound_${VERSION}_linux_amd64       # or linux_arm64
curl -fsSLO "https://github.com/shizukaprotect/hushhound/releases/download/v${VERSION}/${ARCHIVE}.tar.gz"
curl -fsSLO "https://github.com/shizukaprotect/hushhound/releases/download/v${VERSION}/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS &&
  tar -xzf "${ARCHIVE}.tar.gz" &&
  sudo install "${ARCHIVE}/hushhound" /usr/local/bin/
```

**macOS**

```sh
VERSION=0.18.2
ARCHIVE=hushhound_${VERSION}_darwin_arm64      # or darwin_amd64 on Intel
curl -fsSLO "https://github.com/shizukaprotect/hushhound/releases/download/v${VERSION}/${ARCHIVE}.tar.gz"
curl -fsSLO "https://github.com/shizukaprotect/hushhound/releases/download/v${VERSION}/SHA256SUMS"
shasum -a 256 --check --ignore-missing SHA256SUMS &&
  tar -xzf "${ARCHIVE}.tar.gz" &&
  sudo install "${ARCHIVE}/hushhound" /usr/local/bin/
```

**Windows** (PowerShell)

```powershell
$Version = "0.18.2"
$Archive = "hushhound_${Version}_windows_amd64"   # or windows_arm64
Invoke-WebRequest "https://github.com/shizukaprotect/hushhound/releases/download/v$Version/$Archive.zip" -OutFile "$Archive.zip"
(Get-FileHash "$Archive.zip" -Algorithm SHA256).Hash   # compare with the line in SHA256SUMS
Expand-Archive "$Archive.zip" -DestinationPath .
& ".\$Archive\hushhound.exe" version
```

**Build provenance:** every release file is attested by this repository's release workflow.

```sh
gh attestation verify hushhound_0.18.2_linux_amd64.tar.gz --repo shizukaprotect/hushhound
```

</details>

## Commands

| Command | What it scans |
| --- | --- |
| `hushhound scan [path]` | Files in a directory; in a git repository, tracked files plus untracked ones that are not ignored |
| `hushhound history [path] [revisions]` | Lines added by every commit, or only the given revisions |
| `hushhound staged [path]` | What `git commit` is about to record (the pre-commit hook runs this) |
| `hushhound install-hook [path]` | Installs a git pre-commit hook |
| `hushhound rules` | Lists every rule with its severity (`--format json` for scripts; [searchable list](https://shizukaprotect.github.io/hushhound/rules.html)) |

```sh
hushhound scan --no-git ~/projects                     # any folder, git or not
hushhound history . main~50..main                      # only the last 50 commits of main
hushhound scan --min-severity high --format json       # machine-readable, high only
hushhound history --format sarif --output leaks.sarif  # for GitHub code scanning
hushhound history --format csv --output leaks.csv      # for a spreadsheet
hushhound scan --ml all                                # audit: also likely passwords, as low
hushhound scan --verify                                # ask providers which keys still work
docker save myapp -o image.tar && hushhound scan image.tar   # every layer of an image
```

<details>
<summary><b>All flags</b> (flags go before the path)</summary>

| Flag | Effect |
| --- | --- |
| `--format` | `text` (default), `json`, `sarif` for GitHub code scanning, `github` for Actions annotations, `markdown` for a summary table, `csv` for spreadsheets |
| `--output FILE` | Write the report to a file instead of the terminal; a symbolic link there is replaced, not followed |
| `--min-severity` | Hide findings below `low`, `medium` or `high` |
| `--baseline FILE` | Ignore findings recorded in a baseline |
| `--write-baseline FILE` | Record all current findings in a baseline and exit `0` |
| `--config FILE` | Use this config file (default: `.hushhound.json` in the scanned path) |
| `--exit-zero` | Report findings but exit `0` |
| `--no-redact` | Show secrets in full (by default a generated key shows its first four characters, a password nothing); only on your own machine, never in CI logs |
| `--no-git` | `scan` only: walk the directory instead of asking git which files to scan |
| `--no-color` | Plain text output (also when `NO_COLOR` is set) |
| `--keep-test-severity` | Do not lower findings in test files to `low` |
| `--verify` | Ask each key's provider whether it still works (see [Checking keys](#checking-keys-with---verify)); a live key becomes `high` |
| `--no-archives` | `scan` only: skip zip, jar, tar and gzip files instead of opening them |
| `--ml` | Classifier: `confident` (default; machine-generated-looking values, `medium`), `all` (also likely passwords, `low`; for audits) or `off` |

</details>

### Checking keys with `--verify`

With `--verify`, each distinct key whose provider has a read-only identity or listing
endpoint is sent to that provider, and only there, over HTTPS: `api.github.com/user`,
`slack.com/api/auth.test`, `api.stripe.com/v1/balance`, `api.openai.com/v1/models` and so on,
21 providers in all. An AWS access key ID is checked together with the nearest secret access key
in the same file (within 20 lines), with a signed STS `GetCallerIdentity` call. Redirects are not followed, so a key cannot be forwarded elsewhere.
Nothing is created or changed. At most 100 keys of each type are sent, the likeliest first, and
hushhound says how many were not sent or got no answer. The answer is one of:

- **live**: the provider accepted it. The finding becomes `high`, even in a test file. Revoke it.
- **rejected**: refused. Usually revoked or expired, but a key for a self-hosted GitLab or
  GitHub Enterprise server is refused by the public one too, so the severity stays.
- **unknown**: no answer (network, rate limit, server error).

It is off by default, and the GitHub Action never turns it on by itself: checking sends each
key over the network and leaves an entry in the provider's logs. Keys that need a value
found elsewhere (an AWS key ID with no secret key near it, a Shopify token and its shop) are
not checked.

## Pre-commit hook

```sh
hushhound install-hook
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
    fingerprint: e82efb7010ca99788a5b8790

HIGH .env:1:30  Password in a connection URL
    secret:      ******
    rule:        url-credentials
    fingerprint: 7f557c88383da56ecc1c4216

2 finding(s): 1 high, 1 medium, 0 low

hushhound: commit blocked. Remove the secret, or if it is not one, add "hushhound:allow" to the line
or list it in .hushhound.json. To skip the check once: git commit --no-verify
```

</details>

<details>
<summary><b>Using the pre-commit framework instead</b></summary>

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/shizukaprotect/hushhound
    rev: v0.18.2
    hooks:
      - id: hushhound
```

</details>

## GitHub Action

<a href="https://github.com/marketplace/actions/hushhound-git-secret-scanner"><img alt="GitHub Marketplace: Hushhound Git Secret Scanner" src="https://img.shields.io/badge/Marketplace-Hushhound_Git_Secret_Scanner-2088ff?style=flat-square&logo=github"></a>

```yaml
name: secrets

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write          # only needed for the SARIF upload

jobs:
  hushhound:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0          # full history, needed for mode: history

      - uses: shizukaprotect/hushhound@v0
        with:
          mode: history

      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: hushhound.sarif
```

Findings appear as **annotations** on the pull request, as a **summary table** on the job
page, and, with the SARIF upload, as alerts in the **Security** tab.

<details>
<summary><b>Inputs, outputs and pinning</b></summary>

| Input | Default | Meaning |
| --- | --- | --- |
| `mode` | `scan` | `scan` for the checked-out files, `history` for every commit |
| `path` | `.` | Directory to scan |
| `sarif-file` | `hushhound.sarif` | Where to write the SARIF report; empty to skip |
| `fail-on-findings` | `true` | Fail the step when secrets are found |
| `args` | | Extra flags, on one line or several, e.g. `--min-severity high --baseline .hushhound-baseline.json` |

Output: `findings`, the number of findings.

At a release tag the action downloads that release's binary and checks it against
`SHA256SUMS`, so it starts in seconds. `@v0` follows the newest 0.x release, `@v0.18.2` stays on
one version, and a commit SHA (the strongest pin) builds from source with `actions/setup-go`.

</details>

<details>
<summary><b>Pull requests from forks</b></summary>

The scan reads `.hushhound.json` from the checkout, so a pull request can change what is
scanned: disable a rule or skip a folder. hushhound refuses patterns that silence everything and
says in the log what was left out, and the step summary shows text from the config as plain text,
but review changes to `.hushhound.json` like code. To use the base branch's config instead of the
pull request's, read it from there:

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0
- name: hushhound config from the base branch
  run: git show "origin/${GITHUB_BASE_REF:-main}:.hushhound.json" > "$RUNNER_TEMP/hushhound.json" 2>/dev/null || echo '{}' > "$RUNNER_TEMP/hushhound.json"
- uses: shizukaprotect/hushhound@v0
  with:
    mode: history
    args: --config ${{ runner.temp }}/hushhound.json
```

This does not stop a pull request from silencing the scan in other ways: on `pull_request`, GitHub
runs the workflow file as the pull request has it, a `hushhound:allow` comment works on any line,
and a baseline in the repository can be added to. Look for changes under `.github/workflows`, in the
baseline and for new `hushhound:allow` comments in review.

</details>

## Configuration

Silence one line with a comment:

```python
TEST_KEY = "AKIAIOSFODNN7EXAMPLE"  # hushhound:allow
```

<details>
<summary><b><code>.hushhound.json</code> reference</b></summary>

Put it in the repository root. Every field is optional. An unknown field, rule ID or severity
is an error, and so is a pattern that matches everything, so a typo cannot silently change what
is scanned. `scan` and `history` say what was left out: paths, values and
lines that were allowed, and rules that were switched off.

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
| `disable` | Rule IDs to switch off (see `hushhound rules`); `ml-secret` switches the classifier off |
| `allow.paths` | Files to skip, as gitignore-style globs; a leading `/` means the root of the scan (`/build/`). Only `*`, `**` and `?` are special: `[` stands for itself (`pages/[id].js`), and a pattern with `!` in front does not bring files back |
| `allow.regexes` | Drop a finding when the secret matches one of these |
| `rules` | Your own rules: `regex` is required, `group` picks the capture group holding the secret, lowercase `keywords` make it fast, `"entropy": true` also requires a random-looking value |
| `max_file_size` | Skip larger files, in bytes (default 5 MiB) |

</details>

<details>
<summary><b>Baseline for an existing repository</b></summary>

Record findings you have already dealt with (rotated keys, test fixtures) and fail only on
new secrets. Provider tokens, private keys and long random values are recognized by a hash of
the value, so another one is always reported, wherever it is. A hash of a password could be
reversed with a guess list, so a value somebody may have chosen is recognized by its place
instead: the rule, the file, the name it is assigned to and how many there are. If one more
appears in that place, hushhound reports all of them, since it cannot tell which is new. The
price: a password *replaced* by another in the same place is not reported by `scan` or `staged`
(`history` does report it).

**Coming from an older version?** Write the baseline again with 0.18.0 or later. Baselines from
0.16 and 0.17 still load, but some findings may show up as new, and they can hold hashes
of weak passwords; those from 0.15 and older are refused, and up to 0.14 they hash every value.
Review the findings first, and treat a weak password in a published baseline as leaked: the old file
stays in the git history.

```sh
hushhound history --write-baseline .hushhound-baseline.json
git add .hushhound-baseline.json
hushhound history --baseline .hushhound-baseline.json
```

</details>

## Rules

**251 content rules and 3 file-name rules**, plus the classifier. Run `hushhound rules` for the full list.

| Area | Covers |
| --- | --- |
| <img src="docs/icons/branch.svg" width="18" height="18" alt=""> **Source hosting** | GitHub (classic tokens checksum verified), GitLab (personal, deploy, runner, trigger, feed, OAuth, agent, SCIM), Bitbucket, Atlassian |
| <img src="docs/icons/package.svg" width="18" height="18" alt=""> **Registries** | npm (checksum verified), PyPI, RubyGems, Clojars, Docker Hub, JFrog Artifactory |
| <img src="docs/icons/cloud.svg" width="18" height="18" alt=""> **Cloud** | AWS, Amazon Bedrock, Google, Google OAuth, Azure, Entra ID, Alibaba, DigitalOcean, Heroku, Fly.io, Cloudflare, Databricks, Supabase, PlanetScale, Neon, Render, Netlify |
| <img src="docs/icons/blocks.svg" width="18" height="18" alt=""> **Infrastructure** | HashiCorp Vault, Terraform Cloud, Pulumi, Doppler, Tailscale, 1Password, age |
| <img src="docs/icons/brain.svg" width="18" height="18" alt=""> **AI** | OpenAI, Anthropic, Hugging Face, Perplexity, Groq, Replicate, xAI, OpenRouter, LangSmith, Langfuse, Pinecone |
| <img src="docs/icons/card.svg" width="18" height="18" alt=""> **Payments** | Stripe, Shopify, Square, Braintree, Flutterwave, Shippo, Duffel, EasyPost |
| <img src="docs/icons/message.svg" width="18" height="18" alt=""> **Messaging** | Slack, Discord, Teams, Telegram, Twilio, SendGrid, Brevo, Mailchimp, Mailgun, Zapier |
| <img src="docs/icons/wrench.svg" width="18" height="18" alt=""> **Developer tools** | Grafana, Sentry, New Relic, Dynatrace, Postman, Linear, Notion, Airtable, Figma, Typeform, Sourcegraph, Buildkite, CircleCI, PostHog, HubSpot |
| <img src="docs/icons/tag.svg" width="18" height="18" alt=""> **Keyword context** | 75 services whose keys have no prefix, matched next to the service's name: Asana, Algolia, Datadog, Dropbox, Twitch, Twitter, Zendesk, Plaid and more |
| <img src="docs/icons/key.svg" width="18" height="18" alt=""> **Keys and credentials** | PEM, PuTTY and WireGuard private keys, JWTs, passwords in URLs, `Basic` and `Bearer` credentials, NTLM authenticate messages, `curl -u`, Docker and npm config credentials, high-entropy `secret = "..."` values |
| <img src="docs/icons/brain.svg" width="18" height="18" alt=""> **Classifier** | Any value assigned to a secret-looking name (`password`, `x-auth-token`, `<add key="DbPassword" value="…">`, `--token …`) that 300 small decision trees judge to be a real credential; reported as `ml-secret` with its probability |
| <img src="docs/icons/file.svg" width="18" height="18" alt=""> **Files** | `.env`, `id_rsa`, `*.pem`, `*.p12`, keystores, `.netrc`, `.git-credentials`, `terraform.tfstate` |

<details>
<summary><b>How false alarms are kept down</b></summary>

- GitHub and npm tokens end with a CRC32 checksum; a token with a wrong checksum is made up and
  is not reported.
- Keys without a prefix count only next to the provider's name, as in `ASANA_CLIENT_SECRET="…"`.
- The generic rule needs a secret-looking name **and** a random-looking value, and skips
  placeholders (`${API_KEY}`, `{{ .Values.key }}`, `changeme`), paths, URLs, `CONSTANT_NAMES`,
  UUIDs and password hashes.
- Findings in test code and test data (`tests/`, `testdata/`, `fixtures/`, `*_test.go`,
  `*.spec.ts`, `test_*.py`, …) are reported as `low`, so `--min-severity medium` shows only the
  rest. A checksum-verified GitHub or npm token keeps its severity: it is real wherever it is.
- Passwords in URLs that point at `localhost`, `127.0.0.1` or reserved example and test domains
  (`example.com`, `*.test`, `*.local`) are skipped.
- AWS's documented example key and Stripe test keys are ignored; file-name rules skip test
  fixture folders.
- A secret repeated in one file is reported once, with a count.

</details>

## Benchmark

Five scanners, default settings, one 2-core machine: hushhound 0.13.0, gitleaks 8.30.1,
trufflehog 3.100.2, Nosey Parker 0.24.0 and Kingfisher 2.23.0. Each ran without network
access to providers (no key checks). The CredData precision and recall below were measured again
with hushhound 0.18.0 and gitleaks; the times and the other tables are from 0.13.0.

### Independent: Samsung CredData

[CredData](https://github.com/Samsung/CredData) is a public benchmark of 15,758 credentials
in 11,030 files from 337 open-source repositories, each line labeled by hand as a real
credential or not. hushhound's classifier was trained on 60% of those repositories and its
threshold chosen on 10%; the table covers only the other **106 repositories (4,379
credentials) that no part of hushhound was trained on**. A tool finds a credential if it
reports any line of it.

| Held-out repositories | Precision | Recall | F1 | Recall w/o UUID | Time, 1 GB |
| --- | :---: | :---: | :---: | :---: | :---: |
| **hushhound** | 0.848 | 0.443 | 0.582 | 0.560 | 9 s |
| **hushhound `--ml all`** | 0.768 | **0.603** | **0.676** | **0.763** | 8 s |
| gitleaks | 0.844 | 0.212 | 0.339 | 0.268 | 41 s |
| Kingfisher `--confidence low` | 0.887 | 0.208 | 0.337 | 0.263 | 9 s |
| Nosey Parker | 0.700 | 0.172 | 0.277 | 0.219 | 3 s |
| Kingfisher | **0.902** | 0.101 | 0.182 | 0.127 | **3 s** |
| trufflehog | 0.718 | 0.071 | 0.130 | 0.091 | 53 s |

By default hushhound keeps gitleaks' precision and finds 2.1× as many credentials as the
next tool; `--ml all` finds 2.8× as many at a precision of 0.77. Two rules added in 0.13.0
(NATS NKEY seeds and PASERK keys) cover categories that appear in these repositories; they
are public formats, but those two categories were looked at before the rules were written. Kingfisher is the most
precise, but Kingfisher and Nosey Parker both report far fewer of
CredData's credentials, most of which are passwords and keys without a known prefix.

**A second check.** Samsung's [CredSweeper](https://github.com/Samsung/CredSweeper) ships 264
small sample files (MIT License) written to exercise its 156 rules, with the 653 findings
CredSweeper reports on them. hushhound never trained on them. Share of those findings each tool
also reports, on the same line:

| Tool | Found |
| --- | :---: |
| hushhound `--ml all` | **0.573** |
| hushhound | 0.499 |
| Kingfisher `--confidence low` | 0.277 |
| gitleaks | 0.228 |
| Kingfisher | 0.198 |
| Nosey Parker | 0.145 |
| trufflehog | 0.129 |

This set is no longer blind: 0.12.0 found 0.276 (`--ml all` 0.481), and the 27 rules added in
0.13.0 for formats it missed (GitLab CI tokens, the new Cloudflare tokens, SonarQube, PASETO,
SQL statements that set a password, and others) were written after looking at those misses.
The reference is another scanner's output, not hand labels, so this measures coverage only,
not precision; CredData above remains the held-out test.
[`ml/credsweeper_check.py`](ml/credsweeper_check.py) reproduces it.

<details>
<summary><b>How this was measured</b></summary>

- CredData's labels: `T` lines are credentials, `F` lines are not, `X` (ambiguous) count for
  nobody. A finding on an unlabeled line counts as a false alarm. CredData's UUID category is
  mostly plain record IDs (`"id": "…"`), which nothing should report, so the recall without
  it is the more useful number.
- Split: SHA-256 of the repository ID mod 10; 0–6 for development, 7–9 for the test. The
  classifier's settings are chosen by 3-fold cross-validation over the development
  repositories, grouped by repository and with each repository's weight capped, so no single
  repository decides them. No repository is in both parts. Earlier rule changes (0.5.0) were made after a run on the whole
  dataset, so hushhound's rules are not fully independent of it; the classifier is.
- Kingfisher ran with `--no-dedup`, so it reports every location as the others do; with its
  default deduplication its recall is 0.071. Its default reports high and medium confidence;
  `--confidence low` is shown too. Nosey Parker: `scan --git-history none`, then `report`.
- Training data: CredData's development repositories. The cross-validation also tries
  adding every candidate from eight MIT-licensed projects with no real secrets
  ([`ml/negatives.txt`](ml/negatives.txt)) as negatives, at weights 0 to 8, with anything
  reported there counted as a false alarm. Weight 0 scored best, so the shipped model does not
  use them; with weight 4, `--ml all` would report about a quarter fewer findings on fastapi
  and rails and find fewer CredData credentials.
- Reproduce: [`ml/README.md`](ml/README.md) has the commands; `ml/evaluate.py` scores all
  five tools.

</details>

### Speed and noise on eight popular codebases

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/benchmark-dark.svg">
  <img src="docs/benchmark-light.svg" alt="Scan time in seconds on eight codebases, in total: hushhound 3.5 s, Nosey Parker 5.3 s, Kingfisher 7.2 s, gitleaks 14.6 s, trufflehog 32.5 s" width="100%">
</picture>

| | hushhound | gitleaks | trufflehog | Nosey Parker | Kingfisher |
| --- | :---: | :---: | :---: | :---: | :---: |
| Total scan time, 45,319 files | **3.5 s** | 14.6 s | 32.5 s | 5.3 s | 7.2 s |
| Findings on code with no real secrets | 200 | 207 | 75 | 325 | **60** |
| …of which outside test files | 41 | n/a | n/a | n/a | n/a |
| Planted secrets found (of 36) | **36** | 34 | 23 | 29 | 30 |
| Rules or detectors | 254 + classifier | ~220 | **~900** | 183 | ~610 |
| Checks if a key is live (network) | opt-in, 21 providers | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/check.svg" width="16" height="16" alt="yes"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/check.svg" width="16" height="16" alt="yes"> |
| Redaction by default | <img src="docs/icons/check.svg" width="16" height="16" alt="yes"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> |
| File-name rules (`.env`, `id_rsa`) | <img src="docs/icons/check.svg" width="16" height="16" alt="yes"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> |
| Marks test files | <img src="docs/icons/check.svg" width="16" height="16" alt="yes"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> |
| Years of real-world use | <img src="docs/icons/cross.svg" width="16" height="16" alt="no"> | <img src="docs/icons/check.svg" width="16" height="16" alt="yes"> | <img src="docs/icons/check.svg" width="16" height="16" alt="yes"> | <img src="docs/icons/check.svg" width="16" height="16" alt="yes"> | <img src="docs/icons/check.svg" width="16" height="16" alt="yes"> |

<details>
<summary><b>Per-codebase results and how to read them</b></summary>

All five tools scanned the same directories (`hushhound scan --no-git`, `gitleaks dir`,
`trufflehog filesystem --no-verification`, `noseyparker scan --git-history none`,
`kingfisher scan --no-validate --git-history none`), best of three runs. Findings count each
distinct secret once per file.

**Scan time**

| Codebase | Files | hushhound | gitleaks | trufflehog | Nosey Parker | Kingfisher |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Go 1.24 stdlib | 10,703 | 0.86 s | 3.26 s | 9.01 s | 0.80 s | 1.84 s |
| django | 7,109 | 0.46 s | 2.49 s | 4.28 s | 0.70 s | 0.81 s |
| react | 7,353 | 0.51 s | 1.86 s | 4.12 s | 0.65 s | 0.78 s |
| terraform | 5,677 | 0.34 s | 1.68 s | 3.10 s | 0.66 s | 0.79 s |
| express | 216 | 0.03 s | 0.44 s | 1.96 s | 0.53 s | 0.65 s |
| fastapi *(held out)* | 3,305 | 0.46 s | 1.27 s | 3.33 s | 0.67 s | 0.77 s |
| ansible *(held out)* | 5,885 | 0.28 s | 1.48 s | 2.89 s | 0.66 s | 0.77 s |
| rails *(held out)* | 5,071 | 0.59 s | 2.12 s | 3.78 s | 0.66 s | 0.81 s |

**Findings**

| Codebase | hushhound | gitleaks | trufflehog | Nosey Parker | Kingfisher |
| --- | ---: | ---: | ---: | ---: | ---: |
| Go 1.24 stdlib | 75 | 81 | 20 | 48 | 23 |
| django | 9 | 8 | 13 | 106 | 2 |
| react | 4 | 3 | 3 | 3 | 0 |
| terraform | 20 | 65 | 10 | 28 | 12 |
| express | 0 | 0 | 0 | 2 | 0 |
| fastapi *(held out)* | 23 | 21 | 2 | 35 | 3 |
| ansible *(held out)* | 23 | 10 | 19 | 45 | 13 |
| rails *(held out)* | 46 | 19 | 8 | 58 | 7 |

- These repositories contain no real secrets, so nearly every finding from any tool is test
  data or a false alarm. hushhound reports 159 of its 200 as `low` because they are in test
  files; `--min-severity medium` leaves 41. Of the findings the classifier adds, one is outside
  a test file (an example password in an Ansible docstring).
- The 36 planted secrets cover formats every tool supports; hushhound's author wrote that
  test set. trufflehog's and Kingfisher's detectors check structure (a private key must
  parse), which its random values do not satisfy, so their counts understate them.
- hushhound is the fastest in total here, ahead of Nosey Parker (which uses Hyperscan; the
  two are close on the Go standard library), 4× faster than gitleaks and 9× faster than
  trufflehog, with the classifier, archive and base64 scanning on.

**Choose hushhound** for finding the most credentials, including passwords and keys without
a prefix, with redaction and test-file marking by default. **Choose Nosey Parker** for raw
speed on large estates. **Choose Kingfisher or trufflehog** to check hundreds of key types
against their providers. **Choose gitleaks** for a long track record. Running two is cheap.

</details>

## How it works

<details>
<summary><b>Files, history, matching and testing</b></summary>

- **Files:** in a git repository, `git ls-files` lists what to scan; elsewhere the directory is
  walked, skipping `node_modules`, `.venv` and similar folders. If git cannot read the repository, or
  settings inside `.git` hide files, a warning says so. A tracked path that leads out of the
  directory through a link is not read. UTF-16 files (with or without a byte order mark)
  are decoded and scanned. Binary files and files over 5 MiB (`max_file_size`) are skipped, with
  a warning that says how many were too large, symlinks are not followed, and files are scanned in parallel.
- **History and staged changes:** hushhound reads `git log -p` and `git diff --cached` and
  scans only added lines, UTF-16 ones too, with two lines around them to recognize a private key
  replaced under an unchanged header or a string continued on the next line. Archives are not
  opened, only counted in a note. A merge is compared with its first parent. A secret
  is reported once, at the oldest commit that added it; if it is in test files and in others, at the
  oldest one outside them. Every stash is
  read, and files in `.git` that rewrite the ancestry of commits (grafts, replacement refs, the
  commit-graph cache) are not believed. Git runs with external diff drivers, textconv, pagers, file system monitors and signature
  checks switched off, and with no network transport allowed, so a partial clone's missing
  objects are an error rather than a download. These are the settings in a repository's own
  `.git/config` known to make git start a program during these commands, and a test checks each
  of them. Older versions have
  [known vulnerabilities](https://github.com/shizukaprotect/hushhound/security/advisories) here:
  scan a repository you do not trust only with 0.18.0 or later.
  A shallow clone gets a warning, since its older commits cannot be scanned.
- **Matching:** one Aho–Corasick pass over a line, case-insensitive and with a compact table,
  finds which rule keywords occur; only those rules' regular expressions run. Go's RE2 engine
  runs in linear time.
- **Rules as data:** each token format is declared once (prefix, alphabet, length, or the
  provider's name for keys without a prefix); its regex and its test sample are generated
  from that declaration.
- **Classifier:** a line containing a name word (`pass`, `secret`, `token`, `key`, `auth`, …)
  is parsed by hand, without regular expressions, into name–value candidates. 59 features of
  each go through 300 gradient-boosted trees of depth 4 (scikit-learn, exported to a 200 KB
  JSON file embedded in the binary, scored in plain Go). A model trained on other features
  refuses to load. Values a rule already reported are skipped.
- **Hidden secrets:** runs of 20+ base64 characters that decode to text are scanned again;
  string literals joined with `+` or `.` are scanned joined, on one line or across two. A
  decoded secret gets the same fingerprint as the plain one in the same file.
- **Archives:** recognized by their first bytes, not their names, so `docker save` layers
  count. Up to three levels deep; at most 1 GiB, or 200 times the archive's size if that is less (but
  never less than 64 MiB), is scanned, and 4 GiB decompressed. A warning says when something is left
  out: encrypted, damaged or overlapping entries, unknown compression. A zip at the end of another
  file (a self-extracting program) is mentioned, not read. xz, bzip2, zstd, 7-Zip and RAR
  files are counted, not read. Entries are streamed: an entry
  larger than `max_file_size` is skipped after a look at its first bytes unless it is itself an
  archive, and a nested zip over 32 MiB goes through a temporary file. A 400 KB zip bomb that
  expands to 400 MB used 19 MB of memory in our test (1.3 GB before 0.15).
- **Testing:** fake secrets are built at run time, so the repository never contains a
  real-looking one. Fuzz tests for the diff parser, line scanner, glob compiler and candidate
  parser run in CI.

hushhound is a safety net, not a guarantee: a secret in an unknown format, split across lines
or encoded can get through.

</details>

## Found a secret?

> [!IMPORTANT]
> **Revoke or rotate it at the provider first.** Deleting the line, or even rewriting git
> history, does not make it safe: it may already be in forks, clones, CI logs and caches, and
> bots scan public repositories within minutes.

---

<p align="center">
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security policy</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="LICENSE">MIT License</a> ·
  <a href="NOTICE">Notice</a><br>
  <sub>Icons: <a href="https://lucide.dev">Lucide</a> (ISC License, see <a href="docs/icons/LICENSE">docs/icons/LICENSE</a>). Banner dog: "Sniffing dog" by <a href="https://game-icons.net/1x1/delapouite/sniffing-dog.html">Delapouite</a>, <a href="https://creativecommons.org/licenses/by/3.0/">CC BY 3.0</a>, recolored.</sub>
</p>
