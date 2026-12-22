# Security policy

## Reporting a vulnerability

Please report security problems in hushhound privately through
[GitHub's private vulnerability reporting](https://github.com/shizukaprotect/hushhound/security/advisories/new),
not in a public issue. You will get an answer within a week.

Examples of what counts:

- a way to make hushhound run code or write files when it scans a repository you control
  (through git configuration, file names, symlinks or crafted content);
- a secret printed unredacted without `--no-redact`, or stored in a baseline or SARIF file;
- input that makes a scan hang or use unbounded memory;
- a report that shows text from the scanned repository (file names, its `.hushhound.json`) as
  something else: terminal escape sequences, Markdown links or HTML, workflow commands, or a
  formula in a spreadsheet;
- a `scan` or `history` that reports "No secrets found" while it skipped content without saying so
  (`staged`, run on every commit, does not repeat what `.hushhound.json` leaves out).

A secret format hushhound does not detect is a feature request, not a vulnerability: open an
issue with the format (never a real secret).

## Supported versions

Only the latest release gets fixes. Before 1.0 a release may change the baseline format; the
changelog says so under **Breaking**.

## Published advisories

Fixed vulnerabilities are listed under
[Security advisories](https://github.com/shizukaprotect/hushhound/security/advisories) and in
the [changelog](CHANGELOG.md) under **Security**.

## What hushhound does and does not promise

- It never runs a program named by the scanned repository: git runs with file system monitors,
  hooks, signature checks, external diff drivers, textconv, pagers, replacement refs and network
  transports switched off. Tests plant a program in each of the settings we know of that make git
  run one; a new one is a vulnerability we want to hear about.
- It sends nothing over the network unless you pass `--verify`, and then each key only to its
  own provider's HTTPS API, without following redirects.
- It writes only where you tell it to (`--output`, `--write-baseline`, `install-hook`), replacing
  a symbolic link there instead of following it. That holds for the file itself: if one of the folders
  in the path is a link, it is followed, so do not write reports into folders of a repository you do
  not trust (the action refuses a `sarif-file` that leaves the workspace this way). `install-hook` refuses a hooks folder outside the
  repository unless your own global git configuration names it, and never makes a hook with other
  lines in it executable.
- `scan` reads only files inside the directory you name. A `.hushhound.json` that is a link is an
  error.
- It does not promise to find every secret. On the Samsung CredData benchmark it finds 44% of
  labelled secrets by default and 60% with `--ml all`; see the README.
