# Security policy

## Reporting a vulnerability

Please report security problems in hushhound privately through
[GitHub's private vulnerability reporting](https://github.com/shizukaprotect/hushhound/security/advisories/new),
not in a public issue. You will get an answer within a week.

Examples of what counts:

- a way to make hushhound run code or write files when it scans a repository you control
  (through git configuration, file names, symlinks or crafted content);
- a secret printed unredacted without `--no-redact`, or stored in a baseline or SARIF file;
- input that makes a scan hang or use unbounded memory.

A secret format hushhound does not detect is a feature request, not a vulnerability: open an
issue with the format (never a real secret).

## Supported versions

Only the latest release gets fixes.
