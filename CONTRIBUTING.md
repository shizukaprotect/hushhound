# Contributing

```sh
go vet ./... && go test -race ./...
gofmt -l .            # must print nothing
```

## Adding a rule

A token with a fixed prefix (most modern providers): add one line to `TokenFormats()` in
`internal/rules/tokens.go`, e.g. `{"acme-token", "ACME API token", h, []Part{Lit("acme_"), N("alnum", 40)}}`.
The regex and a test sample are generated from it, so `TestTokenFormats` covers it with no
further work.

Anything else:

1. Add it to `Builtin()` in `internal/rules/rules.go` with lowercase `Keywords` that every
   match contains, so the regex only runs on candidate lines.
2. Add a positive case to `TestDetects` and, if the format has look-alikes, a negative case to
   `TestIgnoresLookalikes` in `internal/rules/rules_test.go`.
3. **Never write a secret-shaped string in the source**, not even a fake one: build test values
   at run time with the helpers in `internal/testdata` (`td.J("prefix", td.Rand(...))`).
   hushhound scans itself in CI, and GitHub push protection blocks real-looking tokens.
4. Add the rule to the table in the README and to the CHANGELOG. If the number of rules changes,
   update it in both READMEs, `docs/banner.svg`, `docs/banner.png` and `scripts/build-site.py`.

Prefer formats with a fixed prefix or a checksum. A rule that only matches "40 random
characters" will flood users with false positives.

## Pictures and examples

`docs/demo.gif`, `docs/screens/` and the console examples in the READMEs show real output. After a
change to the output, rebuild them with
`go build -o hushhound . && python3 scripts/make-demo.py --hushhound ./hushhound`.

Questions and ideas are welcome in [Discussions](https://github.com/shizukaprotect/hushhound/discussions); issues labeled [good first issue](https://github.com/shizukaprotect/hushhound/labels/good%20first%20issue) are a good place to start. Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
