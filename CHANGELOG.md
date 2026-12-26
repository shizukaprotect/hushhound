# Changelog

## [Unreleased]

## [0.18.2] — 2026-12-26

Bug fixes only. Formats do not change. Projects that were clean may get new findings, and an existing
baseline may show some findings once as new; the entries below say which.

### Changed
- `install-hook` and `rules` refuse extra arguments and unknown flags, which they used to ignore.

### Fixed
- `url-credentials` finds passwords in URLs without a user name (`redis://:password@host`) and with a
  capitalised scheme (`Postgres://`). An existing baseline may show other passwords in the same file
  once as new.
- Google, SendGrid and Telegram tokens and 20-character GitLab tokens that end in a dash were missed;
  longer GitLab and OpenAI tokens were reported without that dash, and are new to an existing baseline.
- `.env` files with two parts after the name (`.env.production.local`) are flagged.
- Key files such as `certs/client.p12` are flagged: `cert` or `public` in a folder's name now exempts
  only `.pem` files.
- `Latest.java`, `Contest.swift` and similar names no longer count as test files, which lowered their
  findings to low. With `--min-severity medium` such findings now show up.
- `history` and `staged` say how many archives and compressed files they did not open, and `scan`
  mentions a zip archive at the end of another file, such as a self-extracting program.
- A pattern in `allow.paths` that starts with `!` gives a warning: it does not bring files back.
- `hushhound rules -h` and `install-hook -h` exit 0.

## [0.18.1] — 2026-12-26

Bug fixes only. Formats do not change, but an existing baseline may show some findings once as new:
those of the first two entries under "Fixed" and the one under "Changed".

### Security
- File and author names in reports are redacted against every finding of the scan, before any is
  filtered out. Until now a name was only compared with its own finding, so a secret found in one
  file and also part of another file's name could be printed. If you published a report of an older
  version, look through the names in it.

### Changed
- `history` reports a secret that is in a test file and elsewhere at the oldest commit outside test
  files, with that severity. It used to take the oldest commit of all, so `--min-severity medium`
  could pass although the secret was also in production code.

### Fixed
- PGP private keys (`BEGIN PGP PRIVATE KEY BLOCK`) were never reported: the rule's pattern had them, but
  the keyword that decides whether the pattern runs did not.
- Base64-encoded values over 4,096 characters were not decoded, so a Kubernetes secret with a
  4096-bit RSA key was missed, or reported as a generic value if its name looked secret. The
  limit is now 16,384. Such a key is now a `private-key` finding, new to an existing baseline.
- SARIF rules carry the severity of their most severe finding, not of the first.
- `allow.paths` patterns with letters outside ASCII (`türkçe/`) or a leading `/` matched nothing. They
  now skip what they name, and `/**` is refused like `**`.

## [0.18.0] — 2026-12-22

From a full audit of 0.17.0. No format changes; see the first entry about existing baselines.
The most serious problems are described in
[GHSA-cpfm-83xf-5pc3](https://github.com/shizukaprotect/hushhound/security/advisories/GHSA-cpfm-83xf-5pc3).

### Security
- **Write existing baselines again.** Fingerprints of values next to a provider's name
  (`discord_password`, `sentry_…`), of made-up Slack-like tokens and of 56, 64, 96 and 128 hex digits
  (SHA-2) were a hash of the value, so anybody who could read a baseline or SARIF file could test guesses
  for a weak password. They now depend on the place only, and the values are shown as `******`.
  With an old baseline these findings are reported as new; nothing is hidden.
- A `.hushhound.json` that is a symbolic link is refused, and configs are read up to 1 MiB. A
  repository could commit a link to `/dev/zero`, which filled the memory of every command. The same
  went for a baseline kept in the repository, which is now read up to 32 MiB.
- `scan` read files outside the directory when a tracked folder had been replaced by a link, or
  the index held `../` paths.
- `history` believed `.git/info/grafts` and a forged commit-graph file, which can hide commits. (The
  same kind of problem as `git replace` in 0.16.0.)
- `install-hook` made an existing hook executable if it mentioned hushhound, whatever else was in it,
  and wrote through a repository's own `core.hooksPath` or a linked `.git/hooks` to folders
  outside it.
- A report path that is a link to a device or pipe was still followed.
- A config error could print lines that GitHub Actions takes for commands. The older `##[…]`
  syntax is broken up in names too, and GitHub and CSV output spell out control characters as text
  output does.
- A few megabytes of private-key headers on one line, or a small zip listing the same data many
  times, kept a scan busy for minutes to hours and used gigabytes of memory.
- With `--verify`, at most 100 keys per key type are sent, the likeliest first, and unanswered or
  unsent keys are counted. Thousands of made-up keys could hide a live one.
- A secret that is also part of a file or author name is redacted there.
- The action: `args` after the first line were ignored without a word, `--config` included;
  `fail-on-findings: TRUE` meant false; a `sarif-file` in a linked folder was written outside the
  workspace; and a report from the pull request stayed in place when the scan failed.

### Fixed
- `staged` missed a file that replaces a symbolic link.
- `scan` reported a clean result for a directory or file named through a link, and for pipes.
- `staged` and `history` dropped a text file's findings when a NUL byte was added far down in it, and
  a false UTF-16 mark hid a file from every command.
- `history` read only the newest stash.
- More of what is left out is now mentioned: archives and entries that are encrypted, damaged,
  mislabelled or in an unknown compression, data before a zip or after a tar, the rest of a long `.gz`, xz and similar files, lines over
  `max_file_size` in `history`, `allow.paths` inside archives, files hidden by `.git/info/exclude`,
  and tracked files in folders such as `node_modules` when git cannot read the repository.
- `.hushhound.json` itself is scanned.
- An interrupted scan no longer leaves a temporary copy of a nested archive behind (except on
  Windows).
- The install commands in the README stop when the checksum does not match.

## [0.17.0] — 2026-12-22

### Security
- The Markdown report, which the action writes to the step summary, showed a custom rule's
  description as Markdown: a pull request from a fork could put links, images or HTML in the
  summary through its own `.hushhound.json`. Text from the scanned repository is now escaped.
  ([GHSA-899f-w839-x664](https://github.com/shizukaprotect/hushhound/security/advisories/GHSA-899f-w839-x664))
- A config that silences everything is an error: `allow.paths` patterns that match every file
  (`**`, `*`), `allow.regexes` patterns that match any value (`.`, `.{8,}`), and `disable` with
  every rule. They made every scan report "No secrets found".
- `scan` and `history` say how many values `allow.regexes` left out, how many rules are switched
  off, and how many lines a `hushhound:allow` comment left out.
- Error messages that quote the config (a bad regex, for example) spell out control characters,
  like the rest of the terminal output.

### Changed
- **Breaking:** a custom rule's id may hold only letters, digits, dots, dashes and underscores, at
  most 64. Rename rules whose id has a space or another character.
- `docs/1.0-checklist.md` lists what is left before 1.0.
- `SECURITY.md` says what hushhound promises and what it does not, and where advisories are
  published. The README explains how to keep a fork's pull request from changing the config.

## [0.16.0] — 2026-12-22

### Security
- `hushhound history . --output report.json`, with the flag after the path, passed the flag to git:
  the whole history was written to that file, secrets included, and hushhound reported "No
  secrets found" with exit code 0. Options after the path that do not choose commits are now an
  error, for every command. ([GHSA-mc49-3cvw-3p27](https://github.com/shizukaprotect/hushhound/security/advisories/GHSA-mc49-3cvw-3p27))
- Reports and baselines no longer follow a symbolic link at the output path. A repository with a
  link named `hushhound.sarif`, the action's default, could have a file outside it overwritten.
  ([GHSA-mc49-3cvw-3p27](https://github.com/shizukaprotect/hushhound/security/advisories/GHSA-mc49-3cvw-3p27))
- `history` ignores replacement refs (`git replace`), which could show a clean file in place of the
  real one, and git hooks are switched off.
- Passwords are redacted whole. They used to show their first four characters and their length,
  much of a short password. Generated keys still show four characters, to tell them apart.
- At most 4 GiB is decompressed per archive; a 20 MB `tar.gz` could expand to any size.
- File and author names are printed with control and invisible characters spelled out. Escape
  sequences in them could hide a finding on the terminal.
- A line with thousands of findings could stall a scan: 0.15.0 took 9 seconds for 100 kB and
  over two minutes for 400 kB. The time now grows with the length of the line, 1 second for
  1 MB; versions before 0.15.0 were affected too, less badly.
- A baseline written by 0.15.0 could hide a new secret: fingerprints depended only on the place,
  so a new key next to or instead of a known one in the same file, under the same name, was not
  reported by `staged` or `scan`, or the known one was reported in its place. Provider tokens,
  private keys and long random values are now identified by a hash of the value again (not 32 or
  40 hex digits, which may be the MD5 or SHA-1 of a password). Values a
  person may have chosen are still identified by place, so a baseline does not help anyone guess
  them, but when there are more in a place than the baseline covers, all are reported.

### Changed
- Mistakes in `.hushhound.json` that were ignored are errors: an unknown rule ID in `disable`, an
  unknown severity, a rule ID that exists already, a negative `max_file_size`, text after the
  closing brace, and patterns that match everything.
- hushhound says what it left out: paths skipped by `allow.paths`, submodules, directories it could
  not read, archives nested too deep or with too many entries.
- SARIF and GitHub annotations give paths from the current directory, so the action's `path`
  input no longer produces annotations on files that do not exist.
- `history` and `staged` ask git for two lines of context around each change. git itself takes
  about twice as long to produce that, so `history` takes 30% longer on express and 85% longer
  on fastapi.
- **Breaking:** baselines are version 3; versions 1 and 2 are refused with an explanation. Review
  the findings before writing a new one: 0.15.0 may have hidden some. SARIF uses
  `partialFingerprints` `hushhound/v3`, so GitHub code scanning shows existing alerts once more
  as new.

### Fixed
- SARIF paths are written as URIs: a finding in `a#1.py` was attributed to `a`.
- `history` works in bare repositories, and passes on git's reason when it refuses to read one
  (another owner, for example) instead of "not a git repository".
- `history` lost the commit, author and date when `i18n.logOutputEncoding` was UTF-16.
- Base64 without any digit was not decoded: about one in ten encoded AWS key IDs.
- A `.hushhound.json` in a subdirectory, which has no effect, was not scanned.
- `install-hook` overwrote lines added to its hook, and left a hook that was not executable as it
  was, so git ignored it. It also says when `core.hooksPath` shares the hook with other
  repositories.
- Tracked files deleted from the work tree gave a warning each.
- Memory on files with very many findings is down by about half.
- `staged` and `history` missed a private key that replaced another in the same file, because its
  header line does not change, and tokens split over two lines, which `scan` found.
- With a baseline, `staged` misjudged passwords in files whose name starts with a digit and a
  colon (`1:x.py`), which git took for a merge stage.
- Two or more private keys on one line are told apart.
- `staged` (the pre-commit hook) and `history` skipped UTF-16 files as binary; only `scan` read
  them.
- Unencrypted OpenSSH private keys were all taken for the same key, because the first line of
  their body is the same: two in one file were reported as one, and `history` that saw one took
  the others for it. The same went for some keys written on one line, as in JSON, which were
  instead split from their own repeats by whatever line followed them.

## [0.15.0] — 2026-12-22

### Security
- Fingerprints (in baselines, JSON, CSV and SARIF output) were a SHA-256 of the rule and the
  secret, with no salt, so anyone who could read a committed baseline or an uploaded SARIF file
  could test guesses against them and recover a weak password. A fingerprint now depends only on
  where the finding is: rule, file, the name the value is assigned to, and its order among
  findings with the same rule, file and name. Nothing written out is derived from the value.

### Changed
- **Breaking:** baselines are version 2. A version 1 baseline is refused with an explanation;
  write a new one with `--write-baseline` and delete the old file from the repository (its
  history keeps it, so treat any weak password it covered as exposed). A different secret in a
  place the baseline covers is no longer reported. SARIF uses `partialFingerprints`
  `hushhound/v2`, so GitHub code scanning shows existing alerts once more as new.

### Added
- UTF-16 files, as PowerShell, regedit and many Windows tools write them, are decoded and
  scanned. Their NUL bytes made them look binary, so they were skipped.
- `scan` warns how many files were not scanned because they were larger than `max_file_size`.

### Fixed
- Archives used far more memory than README said: an entry over 5 MiB was read into memory in
  case it was a nested archive, so a 400 KB zip bomb took 1.3 GB. Entries are now streamed; a
  large entry that is not an archive is skipped after its first 512 bytes, and a nested zip
  over 32 MiB goes through a temporary file. The same zip now takes 19 MB.
- A `--config` file that does not exist is an error; it used to be ignored, so a typo scanned
  without the allowlist and rules in it.
- `staged` did not check the name of a file renamed or copied to a risky name, such as
  `git mv settings.txt .env`.

## [0.14.1] — 2026-12-22

### Security
- A repository's own `.git/config` could make hushhound run a program: `core.fsmonitor` (`scan`,
  `staged`), `gpg.program` with `log.showSignature` (`history`), and `core.sshCommand` in a
  partial clone (`history`). A normal `git clone` does not copy that file; an unpacked archive
  or a shared folder does. These settings are now overridden and git may not use the network.
  ([GHSA-6wjq-6q6f-cg6j](https://github.com/shizukaprotect/hushhound/security/advisories/GHSA-6wjq-6q6f-cg6j))
- Release binaries, the container image and the action's source build use Go 1.27 instead of
  1.22, which no longer gets security fixes. go.mod still allows building with 1.22, and CI tests
  both.

### Changed
- `history` on a partial clone with missing objects is an error; git used to download them.
- `history` warns when the repository is a shallow clone, and the action adds an annotation.

### Fixed
- `history` missed secrets added in a merge commit or kept in a stash; risky file names in a path
  with a space (`my app/.env`) and binary key files (`*.p12`); and, like `staged`, files marked
  `-diff` or `binary` in `.gitattributes`.
- `log.showRoot=false`, `diff.relative=true` and similar settings in git's configuration hid
  changes from `history`.
- LICENSE pointed to a LICENSE-3RDPARTY file for Lua and zlib that hushhound neither has nor
  needs (it was copied from another project); the note is removed. hushhound has no bundled
  third-party code.
- README: the Rules section said 220 content rules; it is 251 (254 rules with the three
  file-name rules). "Nothing leaves your machine" and the Turkish "no network" now say "unless
  you use `--verify`", which sends each key to its provider.

## [0.14.0] — 2026-12-22

254 rules in all (was 252). Recall and precision on CredData's held-out repositories are
unchanged (0.847 / 0.441 by default).

### Added
- A Turkish README (`README.tr.md`) with installation, quick start, the pre-commit hook and
  the GitHub Action.
- `--format csv`: one row per finding for spreadsheets, secrets redacted as in every format.
  First proposed and implemented by @lejeprince in #11.
  Cells that start with `=`, `+`, `-` or `@` get a leading apostrophe so a spreadsheet does not
  run them as formulas.
- Rule `akamai-edgegrid-token`: Akamai EdgeGrid client and access tokens (`akab-…`) from `.edgerc`
  files. The API host, which has the same prefix, is not reported.
- Rule `salesforce-access-token`: Salesforce OAuth access and session tokens (org ID, `!`, token).
  An org ID on its own is not reported.

## [0.13.0] — 2026-12-22

### Added
- 27 rules, 252 in all: GitLab CI/CD job and registered-runner tokens, the new Cloudflare
  account, user and API key formats, New Relic license keys, Sourcegraph legacy and instance
  tokens, Elasticsearch service tokens, legacy Grafana API keys, Heroku UUID-style keys,
  LlamaCloud, SonarQube (user, project, global), Together AI, Xendit, Daytona, Docker Hub
  organization tokens, Docker Swarm join tokens and unlock keys, Toss Payments live secret
  keys, PASETO tokens, PASERK secret keys, NATS NKEY seeds, and SQL statements that set a
  password (`IDENTIFIED BY`, `WITH PASSWORD`, `PASSWORD('…')`).
- The classifier reports a value that looks like a chosen password (8 to 64 characters, at
  least three of lowercase, uppercase, digits and symbols) by default when it is very sure
  (score 0.9 or more), not only values long enough to look random.

### Changed
- CredData held-out repositories, default mode: recall 0.441 (was 0.398) at the same
  precision, 0.847; 2.1× gitleaks. The NKEY and PASERK categories were looked at before
  those two rules were written.
- `--ml all` no longer reports placeholders ("secret", "changeme", "xxxx") in test files and
  docs: on fastapi and rails it adds 106 findings instead of 190. On CredData this trades
  recall for precision: 0.602 at 0.768, against 0.628 at 0.733 with the new rules and without
  the filter (0.12.0: 0.606 at 0.731).
- About 25% faster: file readers are reused instead of allocated per file, token regexes
  start with their literal prefix so the regexp package can skip ahead, and garbage is
  collected half as often. Eight benchmark codebases: 3.5 s in total (was 4.6 s); Nosey
  Parker 5.3 s. On the Go standard library alone Nosey Parker is still slightly faster.
- The 1Password service account rule accepts URL-safe base64; the Defined Networking rule
  accepts uppercase keys.

### Fixed
- `ml/credsweeper_check.py` counted only the first line of a secret repeated in one file, so
  0.12.0's figures there were too low: they were 0.276 (`--ml all` 0.481), not 0.268 and
  0.400. 0.13.0: 0.499 and 0.573. The new rules were written after looking at that set's
  misses, so it is no longer a blind test.
- Password hashes in yescrypt (`$y$`), sha256-crypt and similar formats are no longer
  classifier candidates.

## [0.12.0] — 2026-12-22

### Changed
- About twice as fast on code with very long lines. On a line past 4 kB, such as minified
  JavaScript or a file inside an archive, each rule now runs only near its keywords (1 kB
  before, 8 kB after); a match that reaches the edge of that window is checked again on the
  whole line, so results do not change. The keyword scan and base64 decoding are faster too.
  Total time on the eight benchmark codebases: 4.6 s, now ahead of Nosey Parker
  (5.0 s). Findings on CredData and on those codebases are identical to 0.11.0.
- Release: the bot's Homebrew and Scoop commit is made through the GitHub API, which signs it,
  so it shows as Verified.
- `--verify`: a Stripe, Anthropic, GitHub or GitLab key that gets HTTP 403 is reported
  live (the key is valid but lacks a permission, as with a Stripe restricted key), where 403
  used to count as rejected. Stripe's and Anthropic's requests were checked against their API
  references.

### Added
- A second, independent check on Samsung CredSweeper's MIT-licensed test samples
  (`ml/credsweeper_check.py`): hushhound reports 0.268 of CredSweeper's 653 findings there
  (`--ml all` 0.400), gitleaks 0.228, Kingfisher 0.198 (0.277 at low confidence).

## [0.11.0] — 2026-12-22

### Added
- Container image: `ghcr.io/shizukaprotect/hushhound` for Linux amd64 and arm64, with git, so
  GitLab CI, Jenkins and other systems can run `history` without installing anything. Built
  from the `Dockerfile` in the release workflow, with a provenance attestation, and tested in
  CI by scanning this repository's files and history from inside the container.

### Changed
- The classifier's settings are chosen by cross-validation over 235 repositories, grouped by
  repository and with each one's weight capped, instead of one validation slice of 36 that a
  single repository could decide. It is now fitted on all development repositories (70%, was
  60%). On CredData's held-out repositories: default mode precision 0.847, recall 0.398 (was
  0.833 and 0.376); `--ml all` 0.731 and 0.606 (was 0.722 and 0.587).
- The search also tried the MIT-licensed negatives and chose weight 0, so the shipped model
  does not use them. `--ml all` reports more on code with no secrets than 0.10.0 did (190
  findings on fastapi and rails, was 142); the default mode is unchanged there.
- `--verify`: every endpoint was checked against the live API. A 2xx answer that is not JSON
  (a captive portal or a proxy's login page) is now unknown instead of live, and Linear's 400
  authentication error counts as rejected.

## [0.10.0] — 2026-12-22

### Added
- `--verify` checks AWS keys: an access key ID and the nearest secret access key in the same
  file (within 20 lines) go to STS `GetCallerIdentity`, signed with Signature Version 4
  (tested against AWS's own test suite). 21 providers in all.
- Rule `ntlm-authenticate`: NTLM type 3 messages, whose challenge response can be cracked
  offline. Negotiate and challenge messages are not reported.

### Changed
- `Basic` and `Bearer` credentials are found outside `Authorization` headers too (in YAML
  lists, JSON values, test fixtures). A Basic value must still decode to `user:password`;
  RFC 7617's `Aladdin:open sesame` example is skipped.
- The classifier reads values in JSON inside strings (`{\"sig\":\"…\"}`).
- On CredData's held-out repositories `--ml all` finds 0.587 of credentials (was 0.578);
  the default mode 0.376 (was 0.375).
- CI: actions/upload-artifact 7.0.2.

## [0.9.0] — 2026-12-21

### Changed
- The classifier also trains on code with no real secrets: every candidate in eight
  MIT-licensed projects (`ml/negatives.txt`, fetched at pinned commits by
  `ml/fetch-negatives.sh`) is a negative example. On fastapi and rails, which no training step
  saw, `--ml all` reports a fifth fewer findings; on CredData's held-out repositories its
  precision rises from 0.698 to 0.732 and its recall goes from 0.601 to 0.578. The default
  mode is unchanged (precision 0.836, recall 0.375).
- Candidates are no longer taken from function calls, index expressions or the gap between
  two string literals (`x = compare(`, `x = env["KEY"]`, `"token(" + n + ")"`).

## [0.8.1] — 2026-12-21

### Removed
- The configuration file name, allow comment and hook marker from before the rename are no
  longer read. Use `.hushhound.json` and `hushhound:allow`; run `hushhound install-hook` to
  refresh an older hook.

### Added
- Project site at https://shizukaprotect.github.io/hushhound/: landing page, documentation,
  a searchable list of every rule and the benchmark. It is built from README.md and
  `hushhound rules --format json` on every change (`scripts/build-site.py`, standard library
  only), so it cannot drift from the README.
- `hushhound rules --format json`: id, description, severity, kind, and whether a checksum
  proves the format or `--verify` can check it.

## [0.8.0] — 2026-12-21

### Changed
- The project has a new name, **hushhound**: the repository, the command, the Go module
  (`github.com/shizukaprotect/hushhound`), the GitHub Action (`shizukaprotect/hushhound@v0`),
  the Homebrew formula and Scoop manifest, and the release archives
  (`hushhound_0.8.0_linux_amd64.tar.gz`, …). Baseline fingerprints are unchanged.

### Documentation
- Benchmarks now include Nosey Parker 0.24.0 and Kingfisher 2.23.0, on CredData and on the
  eight codebases. Nosey Parker is the fastest; hushhound finds the most credentials.
  `ml/evaluate.py` scores both (`--noseyparker`, `--kingfisher`).

## [0.7.0] — 2026-12-21

### Added
- `--verify` asks the provider whether a found key still works: one read-only HTTPS request
  per distinct key, to the provider's own API only, redirects refused. 20 providers (GitHub,
  GitLab, Slack, Discord webhooks, Stripe, OpenAI, Anthropic, npm, SendGrid, Telegram,
  DigitalOcean, Hugging Face, Groq, xAI, OpenRouter, Replicate, Notion, Postman, Mailgun,
  Linear). A live key becomes `high`; results appear as `verification` in JSON and in every
  report. Off by default.
- Base64: runs of 20+ characters that decode to text are scanned again, so a token in a
  Kubernetes secret or a CI variable is found. A generic finding on the encoded value gives
  way to the decoded, specific one; fingerprints match the plain secret.
- Split strings: `"ghp_abc" + "def"` and `'a' . 'b'` are scanned joined, on one line or
  continued on the next.
- Archives: zip, jar, war, tar, gzip and `docker save` images, recognized by content, up to
  three levels deep, with limits on size, entries and total bytes read. Entries are reported
  as `image.tar!layer!etc/app.conf`. `--no-archives` turns this off.

### Changed
- The classifier's name words share the rules' keyword automaton: one pass per line instead
  of two. The classifier skips names of protocol constants and examples (`MagicCookieValue`,
  `example_password`, `fakeToken`); on eight large codebases every finding it adds is now in
  a test file.

## [0.6.0] — 2026-12-21

### Added
- A machine-learning classifier for secrets that no rule describes: passwords, keys and
  tokens in any format, assigned to a secret-looking name (`DB_PASSWORD=…`, `apiKey: …`,
  `<add key="DbPassword" value="…">`, `--token …`, `setSecret("…")`). 300 gradient-boosted
  trees, trained on 60% of the repositories in Samsung's CredData, embedded in the binary
  (200 KB) and scored in plain Go. Findings are `ml-secret`, with a `confidence`.
- `--ml confident|all|off`. The default reports only values that look machine-generated, as
  `medium`. `all` also reports likely passwords as `low`, for audits.
- On the 106 CredData repositories the classifier never saw: recall 0.245 with rules alone,
  0.381 by default at precision 0.841 (gitleaks: 0.212 at 0.844), 0.596 with `--ml all` at
  0.702.
- `ml/train.py`, `ml/evaluate.py` and `ml/README.md` rebuild and check the model.
- A fuzz test for the candidate parser.

### Changed
- CI's self-scan reports `medium` and up; test files hold fake secrets on purpose.

### Fixed
- The README's manual install commands had `VERSION` mangled into `0.5.0SION`.

## [0.5.0] — 2026-12-21

### Fixed
- 0.4.0 matched the test-file pattern on every line instead of once per file, which made
  scans about 5× slower. Back to 0.3 speed.
- Every PEM private key had the same fingerprint (its header line), so several keys in one
  file, or across history, were reported as one finding, and a baseline that accepted one key
  accepted all. The fingerprint now includes the first line of the key body.
- `hushhound scan path/to/file` failed looking for `.hushhound.json` inside the file.
- The Twitter bearer token rule matched long runs of `A` in base64 data; it now requires the
  URL-encoded characters every real token has.

### Changed
- The generic rule also catches unquoted values (`.env`, `.ini`, `.properties`, YAML) and the
  bare name `key`, and skips identifiers (values with few switches between lowercase,
  uppercase and digits, such as `EncapsulationKeySize768`) and values in checksummed token
  formats whose checksum failed.
- A secret repeated in one file lists all its lines (`lines` in JSON and in the text report).

### Added
- README: results on Samsung's independent CredData benchmark (precision 0.862, recall 0.446,
  F1 0.588; gitleaks 0.840 / 0.449 / 0.585).

## [0.4.0] — 2026-12-21

### Added
- Install with Homebrew (`brew tap shizukaprotect/hushhound https://github.com/shizukaprotect/hushhound`)
  or Scoop (`scoop bucket add hushhound https://github.com/shizukaprotect/hushhound`). The
  release workflow updates the formula and the manifest; CI installs both from the release.
- Issue templates for false positives, missed formats and bugs.
- `--keep-test-severity`.

### Changed
- Findings in test code and test data are reported as `low` and marked "in a test file"
  (`in_test` in JSON). Checksum-verified GitHub and npm tokens keep their severity. On the
  eight benchmark codebases this moves 60 of 81 findings out of `--min-severity medium`.
- Passwords in URLs pointing at localhost, 127.0.0.1 or reserved example/test domains are no
  longer reported.

## [0.3.0] — 2026-12-21

### Added
- 122 new rules: 219 content rules instead of 97, 222 with the three file-name rules.
  - 75 keyword-context rules for providers whose keys have no prefix (Asana, Algolia,
    Datadog, Dropbox, Twitch, Twitter, Zendesk, Plaid, …): the key counts only next to the
    provider's name, as in `ASANA_CLIENT_SECRET="…"`.
  - 41 more prefixed token formats: Google OAuth, Amazon Bedrock, OpenRouter, LangSmith,
    Langfuse, Pinecone, Neon, Render, Netlify, Tailscale, Buildkite, CircleCI, Contentful,
    PostHog, HubSpot, Atlassian, Bitbucket, Braintree, Square, Flutterwave, MaxMind, and more.
  - HTTP and config rules: `Authorization: Basic` (only when it decodes to `user:password`)
    and `Bearer` headers, `curl -u`, WireGuard private keys, Docker `config.json` and `.npmrc`
    credentials.
- Every new rule's regex and test sample are generated from one declaration.
- The README compares hushhound with gitleaks and trufflehog.

### Changed
- The keyword prefilter folds ASCII case itself and uses a compressed table, so scans stay as
  fast as 0.2 with more than twice the rules.
- A token format's prefilter keyword is its longest literal.

## [0.2.2] — 2026-12-21

### Changed
- The GitHub Action is listed as "Hushhound Git Secret Scanner": the previous display name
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
- A moving major tag (`v0`): `uses: shizukaprotect/hushhound@v0` follows the newest 0.x release.

### Changed
- The GitHub Action downloads the release binary for its tag and checks it against
  `SHA256SUMS` instead of compiling, so it starts in seconds and no longer installs Go on the
  runner. At a branch or commit SHA it still builds from source.
- The Action is listed as "hushhound secret scanner".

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
- `.hushhound.json` config (disable rules, allow paths and values, custom rules), inline
  `hushhound:allow`, and fingerprint baselines.
- `install-hook`, a pre-commit framework hook and a GitHub Action.
- Prebuilt binaries for Linux, macOS and Windows (amd64, arm64) with SHA256SUMS and build
  provenance attestations.
- Fuzz tests for the diff parser, line scanner and glob compiler, run in CI.
