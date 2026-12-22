## What and why

<!-- What does this change, and why is it needed? Link an issue if there is one. -->

## Checklist

- [ ] `go vet ./...` and `go test ./...` pass
- [ ] A new or changed rule has a test sample built at run time (see `internal/testdata`), never
      a literal secret in the source
- [ ] No new dependency outside the Go standard library
- [ ] Recall or precision changes are measured (`ml/evaluate.py`, `ml/credsweeper_check.py`) and
      stated here
- [ ] CHANGELOG.md updated if users will notice the change
