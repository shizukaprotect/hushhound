// Command hushhound finds secrets (API keys, tokens, private keys, .env files) in a directory,
// in a git repository's history, or in the changes about to be committed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/shizukaprotect/hushhound/internal/config"
	"github.com/shizukaprotect/hushhound/internal/ml"
	"github.com/shizukaprotect/hushhound/internal/report"
	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/safefile"
	"github.com/shizukaprotect/hushhound/internal/scan"
	"github.com/shizukaprotect/hushhound/internal/verify"
)

// version is set at build time (-ldflags "-X main.version=v1.0.0"); `go install` builds read
// it from the module instead.
var version = ""

func getVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

const usage = `hushhound finds secrets before they leak.

Usage:
  hushhound scan    [flags] [path]          scan files in a directory (default: .)
  hushhound history [flags] [repo] [rev...] scan every commit in a git repository's history
  hushhound staged  [flags] [repo]          scan staged changes (what the pre-commit hook runs)
  hushhound install-hook [repo]             install a git pre-commit hook that runs "staged"
  hushhound rules                           list the built-in rules
  hushhound version

Flags (scan, history, staged):
`

// Exit codes.
const (
	exitClean    = 0
	exitFindings = 1
	exitError    = 2
)

func main() {
	// A scan allocates many short-lived line strings and keeps little; collecting garbage
	// half as often is about 6% faster and stays well under 100 MB. GOGC still overrides.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(200)
	}
	// past this the collector works harder instead of letting garbage pile up; not a hard limit
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(256 << 20)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	format, output, configPath, baseline, writeBaseline, minSeverity, ml             string
	noRedact, exitZero, noGit, noColor, keepTestSeverity, noArchives, verify, access bool
}

func flags(name string, stderr io.Writer) (*flag.FlagSet, *options) {
	o := &options{}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.format, "format", "text", "output format: text, json, sarif, github (Actions annotations), markdown or csv")
	fs.StringVar(&o.output, "output", "", "write the report to this file instead of stdout")
	fs.StringVar(&o.configPath, "config", "", "config file (default: <path>/"+config.FileName+")")
	fs.StringVar(&o.baseline, "baseline", "", "ignore findings listed in this baseline file")
	fs.StringVar(&o.writeBaseline, "write-baseline", "", "write all current findings to this baseline file and exit 0")
	fs.StringVar(&o.minSeverity, "min-severity", "low", "report only findings at or above: low, medium or high")
	fs.BoolVar(&o.noRedact, "no-redact", false, "print secrets in full (never use this in CI logs)")
	fs.BoolVar(&o.exitZero, "exit-zero", false, "exit 0 even when secrets are found")
	fs.BoolVar(&o.noColor, "no-color", false, "plain text output (also when NO_COLOR is set)")
	fs.StringVar(&o.ml, "ml", "confident", "machine-learning classifier for secrets no rule describes: off, confident (only values that look machine-generated, reported as medium) or all (also likely passwords, reported as low)")
	fs.BoolVar(&o.access, "access", false, "also say whose each live key is and what it may do, if its provider tells (turns on --verify; no further request)")
	fs.BoolVar(&o.verify, "verify", false, "ask each key's provider whether it still works (one read-only HTTPS request per key, sent only to that provider)")
	fs.BoolVar(&o.keepTestSeverity, "keep-test-severity", false, "do not lower the severity of findings in test files to low")
	if name == "scan" {
		fs.BoolVar(&o.noArchives, "no-archives", false, "do not look inside zip, jar, tar and gzip files (docker save output included)")
		fs.BoolVar(&o.noGit, "no-git", false, "walk the directory instead of asking git which files are tracked")
	}
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	return fs, o
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		f, _ := flags("scan", stderr)
		f.PrintDefaults()
		return exitError
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "hushhound", getVersion())
		return exitClean
	case "rules":
		return listRules(rest, stdout, stderr)
	case "install-hook":
		return installHook(rest, stdout, stderr)
	case "ml-features":
		// undocumented: writes the classifier's training data (no secret values), see ml/README.md
		return mlFeatures(rest, stdout, stderr)
	case "scan", "history", "staged":
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		f, _ := flags("scan", stdout)
		f.SetOutput(stdout)
		f.PrintDefaults()
		return exitClean
	default:
		fmt.Fprintf(stderr, "hushhound: unknown command %q (try \"hushhound help\")\n", cmd)
		return exitError
	}

	fs, o := flags(cmd, stderr)
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitClean
		}
		return exitError
	}
	target := "."
	var revs []string
	if fs.NArg() > 0 {
		target = fs.Arg(0)
		revs = fs.Args()[1:]
	}
	if cmd != "history" && len(revs) > 0 {
		for _, a := range revs {
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(stderr, "hushhound %s: flags go before the path: hushhound %s %s … %s\n", cmd, cmd, a, target)
				return exitError
			}
		}
		fmt.Fprintf(stderr, "hushhound %s: takes one path, got %d\n", cmd, fs.NArg())
		return exitError
	}
	if o.format != "text" && o.format != "json" && o.format != "sarif" && o.format != "github" && o.format != "markdown" && o.format != "csv" {
		fmt.Fprintf(stderr, "hushhound: unknown format %q\n", o.format)
		return exitError
	}
	minRank, ok := map[string]int{"low": 0, "medium": 1, "high": 2}[o.minSeverity]
	if !ok {
		fmt.Fprintf(stderr, "hushhound: unknown severity %q\n", o.minSeverity)
		return exitError
	}

	cfgPath := o.configPath
	if cfgPath == "" {
		dir := target
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			dir = filepath.Dir(target) // scanning one file: its folder holds the config
		}
		cfgPath = filepath.Join(dir, config.FileName)
	} else if _, err := os.Stat(cfgPath); err != nil {
		// a missing default config is normal; a config named on the command line must exist,
		// or a typo would silently scan without its allowlist and rules
		fmt.Fprintln(stderr, "hushhound: --config:", err)
		return exitError
	}
	load := config.Load
	if o.configPath == "" {
		load = config.LoadRepo
	}
	cfg, err := load(cfgPath)
	if err != nil {
		// one line: the message quotes the config, which must not get to start a line of its own
		fmt.Fprintln(stderr, "hushhound:", report.Clean(err.Error()))
		return exitError
	}
	sc, err := scan.New(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "hushhound:", report.Clean(err.Error()))
		return exitError
	}
	sc.KeepTestSeverity = o.keepTestSeverity
	sc.NoArchives = o.noArchives
	switch o.ml {
	case "off":
		sc.ML = nil
	case "confident":
		sc.MLAll = false
	case "all":
		sc.MLAll = true
	default:
		fmt.Fprintf(stderr, "hushhound: -ml must be off, confident or all, not %q\n", o.ml)
		return exitError
	}

	var findings []scan.Finding
	switch cmd {
	case "scan":
		// a link named on the command line is meant; links found while scanning are not followed
		where := target
		if real, err := filepath.EvalSymlinks(target); err == nil {
			where = real
		}
		if info, err := os.Stat(where); err != nil {
			fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
			return exitError
		} else if !info.IsDir() {
			if !info.Mode().IsRegular() {
				fmt.Fprintf(stderr, "hushhound: %s is neither a file nor a directory\n", report.Clean(target))
				return exitError
			}
			findings, err = sc.ScanFile(where, filepath.ToSlash(target))
			if unread := (*os.PathError)(nil); errors.As(err, &unread) {
				fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
				return exitError
			} else if err != nil { // part of an archive, say; the rest was scanned
				fmt.Fprintln(stderr, "hushhound: warning:", report.Clean(err.Error()))
				err = nil
			}
			break
		}
		var errs []error
		findings, errs = sc.ScanDir(where, !o.noGit)
		for _, e := range errs {
			kind := "warning"
			if note := scan.Note(""); errors.As(e, &note) {
				kind = "note"
			}
			fmt.Fprintf(stderr, "hushhound: %s: %s\n", kind, report.Clean(e.Error()))
		}
	case "history":
		if err := scan.CheckRepo(target); err != nil {
			fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
			return exitError
		}
		if scan.IsShallow(target) {
			fmt.Fprintln(stderr, "hushhound: warning: this is a shallow clone, so older commits are missing and were not scanned; run \"git fetch --unshallow\" first (in GitHub Actions: fetch-depth: 0)")
		}
		findings, err = sc.ScanHistory(target, revs)
	case "staged":
		findings, err = sc.ScanStaged(target)
	}
	if err != nil {
		fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
		return exitError
	}
	if n := sc.TooLarge(); n > 0 {
		fmt.Fprintf(stderr, "hushhound: warning: %d file(s) larger than %s were not scanned; raise max_file_size in %s to include them\n", n, sizeText(sc.MaxFileSize), config.FileName)
	}
	if n := sc.Packed(); n > 0 {
		fmt.Fprintf(stderr, "hushhound: note: %d file(s) compressed with xz, bzip2, zstd, 7-Zip or RAR were not scanned; unpack them first\n", n)
	}
	if n := sc.Unopened(); n > 0 {
		fmt.Fprintf(stderr, "hushhound: note: %d archive(s) or compressed file(s) were not opened, since %s reads only text; use \"hushhound scan\" to look inside\n", n, cmd)
	}
	if n := sc.Nested(); n > 0 {
		fmt.Fprintf(stderr, "hushhound: note: %d submodule(s) or nested repositories were not scanned; scan each by its own path\n", n)
	}
	if cmd != "staged" {
		for _, g := range cfg.Allow.Paths {
			if strings.HasPrefix(g, "!") {
				fmt.Fprintf(stderr, "hushhound: warning: allow.paths in %s: %s is taken as a file name that starts with \"!\"; it does not bring back what another pattern skips\n", report.Clean(cfgPath), report.Clean(g))
			}
		}
	}
	if n := sc.Excluded(); n > 0 && cmd != "staged" {
		fmt.Fprintf(stderr, "hushhound: note: %d path(s) skipped because of allow.paths in %s\n", n, report.Clean(cfgPath))
	}
	if cmd != "staged" { // a commit hook would repeat these every time
		if n := sc.Silenced(); n > 0 {
			fmt.Fprintf(stderr, "hushhound: note: %d value(s) not reported because of allow.regexes in %s\n", n, report.Clean(cfgPath))
		}
		if n := len(cfg.Disable); n > 0 {
			fmt.Fprintf(stderr, "hushhound: note: %d rule(s) switched off in %s\n", n, report.Clean(cfgPath))
		}
		if n := sc.Marked(); n > 0 {
			fmt.Fprintf(stderr, "hushhound: note: %d line(s) not scanned because of a hushhound:allow comment\n", n)
		}
	}

	named := scan.NamedSecrets(findings) // before any finding is left out
	rank := map[rules.Severity]int{rules.Low: 0, rules.Medium: 1, rules.High: 2}
	// atLeast drops the findings below --min-severity. It runs after --verify, so a key the
	// provider accepts is raised to high and shown even if it was found at a lower severity.
	atLeast := func() {
		kept := findings[:0]
		for _, f := range findings {
			if rank[f.Severity] >= minRank {
				kept = append(kept, f)
			}
		}
		findings = kept
	}

	// The baseline is applied, and a new one written, before --verify: a finding the
	// baseline accepts is not reported, so its key is not sent to its provider either,
	// and writing a baseline reports nothing that a check could change.
	if o.writeBaseline != "" {
		atLeast()
		if err := scan.WriteBaseline(o.writeBaseline, findings); err != nil {
			fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
			return exitError
		}
		fmt.Fprintf(stderr, "hushhound: wrote %d fingerprint(s) to %s\n", len(findings), o.writeBaseline)
		return exitClean
	}
	if o.baseline != "" {
		known, err := scan.LoadBaseline(o.baseline)
		if err != nil {
			fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
			return exitError
		}
		var unsure int
		findings, unsure = scan.Filter(findings, known, rules.Severity(o.minSeverity))
		if unsure > 0 {
			fmt.Fprintf(stderr, "hushhound: note: %d finding(s) shown are in the baseline, but there are now more passwords in the same place than it covers, and hushhound cannot tell which one is new\n", unsure)
		}
	}

	if o.verify || o.access {
		custom := cfg.Verifiers()
		if o.configPath == "" && len(custom) > 0 {
			// the scanned directory brought this config along and could name any server
			fmt.Fprintf(stderr, "hushhound: note: the verify checks of %d rule(s) in %s were not used; to send keys where they say, name the file with --config\n", len(custom), report.Clean(cfgPath))
			custom = nil
		}
		verifyFindings(findings, custom, o.access, stderr)
	}
	atLeast()
	if !o.noRedact {
		scan.RedactAll(findings, named)
	}

	if o.format == "sarif" || o.format == "github" {
		// GitHub looks these files up from the directory the job runs in
		prefix := pathPrefix(cmd, target)
		for i := range findings {
			findings[i].File = path.Join(prefix, findings[i].File)
		}
	}

	color := !o.noColor && o.output == "" && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)
	ropts := report.Options{Color: color, Version: getVersion()}
	write := func(out io.Writer) error {
		switch o.format {
		case "json":
			return report.JSON(out, findings)
		case "sarif":
			return report.SARIF(out, findings, ropts)
		case "github":
			return report.GitHub(out, findings)
		case "markdown":
			return report.Markdown(out, findings)
		case "csv":
			return report.CSV(out, findings)
		}
		return report.Text(out, findings, ropts)
	}
	if o.output != "" {
		err = safefile.Write(o.output, o.noRedact, write)
	} else {
		err = write(stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
		return exitError
	}
	if cmd == "staged" && len(findings) > 0 && !o.exitZero {
		fmt.Fprintln(stderr, "\nhushhound: commit blocked. Remove the secret, or if it is not one, add \"hushhound:allow\" to the line\nor list it in .hushhound.json. To skip the check once: git commit --no-verify")
	}
	if len(findings) > 0 && !o.exitZero {
		return exitFindings
	}
	return exitClean
}

// cleanLines is report.Clean for a message of several lines, as git writes them.
func cleanLines(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = report.Clean(strings.TrimLeft(lines[i], "\t"))
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "::") {
			lines[i] = `\x3a` + strings.TrimSpace(lines[i])[1:] // not a command to GitHub Actions
		}
	}
	return strings.Join(lines, "\n")
}

// pathPrefix is what to put before the paths of findings to make them relative to the current
// directory: the scanned directory, or for git commands the root of the repository. It is empty
// when that is the current directory or outside it.
func pathPrefix(cmd, target string) string {
	if cmd == "scan" {
		if info, err := os.Stat(target); err != nil || !info.IsDir() {
			return ""
		}
	} else if target = scan.TopLevel(target); target == "" {
		return ""
	}
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	if target, err = filepath.Abs(target); err != nil {
		return ""
	}
	// git resolves links in the path of a repository, os.Getwd may not
	if c, err := filepath.EvalSymlinks(cwd); err == nil {
		cwd = c
	}
	if t, err := filepath.EvalSymlinks(target); err == nil {
		target = t
	}
	rel, err := filepath.Rel(cwd, target)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return ""
	}
	return filepath.ToSlash(rel)
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func listRules(args []string, w, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitClean
		}
		return exitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "hushhound rules: takes no arguments, got %q\n", fs.Arg(0))
		return exitError
	}
	type ruleInfo struct {
		ID          string         `json:"id"`
		Description string         `json:"description"`
		Severity    rules.Severity `json:"severity"`
		Kind        string         `json:"kind"`               // content, file-name or classifier
		Checksum    bool           `json:"checksum,omitempty"` // a built-in checksum proves the format
		Verifiable  bool           `json:"verifiable,omitempty"`
	}
	var all []ruleInfo
	for _, r := range rules.Builtin() {
		all = append(all, ruleInfo{r.ID, r.Description, r.Severity, "content", r.Verified, verify.Checkable(r.ID)})
	}
	for _, r := range rules.BuiltinPaths() {
		all = append(all, ruleInfo{r.ID, r.Description, r.Severity, "file-name", false, false})
	}
	all = append(all, ruleInfo{scan.MLRuleID, "Secret-looking value (machine-learning classifier)", rules.Medium, "classifier", false, false})
	switch *format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(all); err != nil {
			return exitError
		}
	case "text":
		for _, r := range all {
			note := ""
			if r.Kind != "content" {
				note = " (" + r.Kind + ")"
			}
			fmt.Fprintf(w, "%-26s %-7s %s%s\n", r.ID, r.Severity, r.Description, note)
		}
	default:
		fmt.Fprintf(stderr, "hushhound rules: unknown format %q\n", *format)
		return exitError
	}
	return exitClean
}

const hookMarker = "# installed by hushhound"

func installHook(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install-hook", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: hushhound install-hook [repo]\n\nInstalls a git pre-commit hook that runs \"hushhound staged\" in repo (default: .).\n")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitClean
		}
		return exitError
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "hushhound install-hook: takes one repository, got %d\n", fs.NArg())
		return exitError
	}
	repo := "."
	if fs.NArg() > 0 {
		repo = fs.Arg(0)
	}
	out, err := exec.Command("git", "-C", repo, "rev-parse", "--git-path", "hooks").Output()
	if err != nil {
		fmt.Fprintf(stderr, "hushhound: %s is not a git repository\n", repo)
		return exitError
	}
	dir := strings.TrimSpace(string(out))
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(repo, dir)
	}
	if err := hooksDirIsOwn(repo, dir); err != nil {
		fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
		return exitError
	}
	path := filepath.Join(dir, "pre-commit")
	const script = "#!/bin/sh\n" + hookMarker + "\nexec hushhound staged\n"
	if info, err := os.Lstat(path); err == nil {
		var old []byte
		if info.Mode().IsRegular() && info.Size() < 1<<20 {
			old, _ = os.ReadFile(path)
		}
		if !strings.Contains(string(old), hookMarker) {
			fmt.Fprintf(stderr, "hushhound: %s already exists and was not installed by hushhound; add \"hushhound staged\" to it yourself\n", report.Clean(path))
			return exitError
		}
		if string(old) != script {
			// ours, with lines added since: keep them
			if !strings.Contains(string(old), "hushhound staged") {
				fmt.Fprintf(stderr, "hushhound: %s was changed and no longer runs hushhound; add \"hushhound staged\" to it yourself\n", report.Clean(path))
				return exitError
			}
			if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
				// git ignores it as it is. Making it run would run whatever else it holds, and a
				// repository from an archive can bring a hook along.
				fmt.Fprintf(stderr, "hushhound: %s has other lines in it and is not executable, so git ignores it; read it, then run: chmod +x on it, or delete it and run install-hook again\n", report.Clean(path))
				return exitError
			}
			fmt.Fprintf(stdout, "%s already runs hushhound; left as it is\n", report.Clean(path))
			return exitClean
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
		return exitError
	}
	err = os.WriteFile(path, []byte(script), 0o755)
	if err == nil {
		err = os.Chmod(path, 0o755) // git ignores a hook that is not executable, and WriteFile keeps an old file's mode
	}
	if err != nil {
		fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
		return exitError
	}
	fmt.Fprintf(stdout, "Installed %s\n", report.Clean(path))
	if out, err := exec.Command("git", "-C", repo, "config", "core.hooksPath").Output(); err == nil {
		fmt.Fprintf(stdout, "Git is set to use this folder for hooks (core.hooksPath = %s); every repository with that setting runs this one.\n", report.Clean(strings.TrimSpace(string(out))))
	}
	return exitClean
}

// hooksDirIsOwn returns an error if the repository itself sends its hooks somewhere outside it,
// through core.hooksPath in its own config or a link at .git/hooks. The user's global setting
// may point anywhere.
func hooksDirIsOwn(repo, dir string) error {
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).Output()
		if err != nil {
			return ""
		}
		return strings.TrimRight(string(out), "\r\n")
	}
	if set := git("config", "core.hooksPath"); set != "" && (set == git("config", "--global", "--includes", "core.hooksPath") || set == git("config", "--system", "--includes", "core.hooksPath")) {
		return nil
	}
	real := func(p string) string {
		if !filepath.IsAbs(p) {
			p = filepath.Join(repo, p)
		}
		p, err := filepath.Abs(p)
		if err != nil {
			return ""
		}
		for rest := ""; ; {
			if r, err := filepath.EvalSymlinks(p); err == nil {
				return filepath.Join(r, rest)
			}
			if _, err := os.Lstat(p); err == nil {
				return "" // a link to nowhere
			}
			parent := filepath.Dir(p)
			if parent == p {
				return ""
			}
			rest, p = filepath.Join(filepath.Base(p), rest), parent
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	to := real(abs)
	// the work tree is the folder with .git in it; git would believe core.worktree
	top := real(".")
	for top != "" {
		if _, err := os.Lstat(filepath.Join(top, ".git")); err == nil {
			break
		}
		if parent := filepath.Dir(top); parent != top {
			top = parent
		} else {
			top = ""
		}
	}
	for _, own := range []string{git("rev-parse", "--git-common-dir"), top} {
		if own == "" || to == "" {
			continue
		}
		if rel, err := filepath.Rel(real(own), to); err == nil && filepath.IsLocal(rel) {
			return nil
		}
	}
	return fmt.Errorf("this repository keeps its hooks outside itself, in %s; not writing there", dir)
}

// mlFeatures writes one JSON line per ML candidate in a directory: file, line and the feature
// vector, never the value itself. ml/train.py joins these with CredData's labels.
func mlFeatures(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: hushhound ml-features DIR")
		return exitError
	}
	files, err := scan.ListFiles(args[0], false)
	if err != nil {
		fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
		return exitError
	}
	// rules alone, to mark the candidates a rule already reports: the scanner never asks the
	// classifier about those, so training should not either
	rulesOnly, err := scan.New(nil)
	if err != nil {
		fmt.Fprintln(stderr, "hushhound:", cleanLines(err.Error()))
		return exitError
	}
	rulesOnly.ML = nil
	enc := json.NewEncoder(stdout)
	for _, rel := range files {
		if ml.SkipFile(rel) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(args[0], filepath.FromSlash(rel)))
		if err != nil || len(data) > scan.DefaultMaxFileSize || bytes.IndexByte(data[:min(len(data), 8192)], 0) >= 0 {
			continue
		}
		for n, line := range strings.Split(string(data), "\n") {
			cs := ml.Candidates(strings.TrimRight(line, "\r"))
			if len(cs) == 0 {
				continue
			}
			found := rulesOnly.ScanLine(rel, n+1, line)
			for _, c := range cs {
				covered := false
				for _, f := range found {
					covered = covered || strings.Contains(f.Secret, c.Value) || strings.Contains(c.Value, f.Secret)
				}
				_ = enc.Encode(map[string]any{"file": rel, "line": n + 1, "kind": c.Kind, "covered": covered, "f": ml.Features(c, line, rel)})
			}
		}
	}
	return exitClean
}

// maxChecksPerRule bounds how many keys one provider is asked about, so that a repository full
// of made-up keys neither hides a real one behind them nor makes this machine flood a provider.
const maxChecksPerRule = 100

// verifyFindings checks the keys whose provider has a read-only check, and marks the
// findings. A live key becomes high severity wherever it is, test files included.
func verifyFindings(findings []scan.Finding, custom map[string]*verify.Request, access bool, stderr io.Writer) {
	v := verify.New(getVersion())
	v.Custom, v.Access = custom, access
	jobs := map[int]verify.Job{} // finding index -> its check
	for i, f := range findings {
		if f.Secret != "" && v.Supported(f.RuleID) {
			jobs[i] = verify.Job{RuleID: f.RuleID, Key: f.Secret}
		}
	}
	for i, j := range awsPairs(findings) {
		jobs[i] = j
	}
	if len(jobs) == 0 {
		return
	}
	list, left := chooseChecks(findings, jobs)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	results := v.CheckAll(ctx, list)
	live := 0
	for i, j := range jobs {
		r := results[j]
		if r.Status == "" {
			continue
		}
		findings[i].Verification, findings[i].VerifiedBy = string(r.Status), r.Host
		if r.Status == verify.Live {
			findings[i].Severity, findings[i].InTest = rules.High, false
			findings[i].Access = (*scan.Access)(r.Access)
			live++
		}
	}
	unanswered := 0
	for _, r := range results {
		if r.Status == verify.Unknown {
			unanswered++
		}
	}
	fmt.Fprintf(stderr, "hushhound: checked %d key(s) with their providers: %d finding(s) live\n", len(results)-unanswered, live)
	if unanswered > 0 {
		fmt.Fprintf(stderr, "hushhound: warning: %d key(s) got no clear answer; they may be live\n", unanswered)
	}
	if left > 0 {
		fmt.Fprintf(stderr, "hushhound: warning: %d key(s) were not checked, since at most %d are per provider key type; they may be live\n", left, maxChecksPerRule)
	}
}

// chooseChecks returns the distinct jobs to run, the likeliest real keys first (not in a test
// file, higher severity), and how many the limit left out.
func chooseChecks(findings []scan.Finding, jobs map[int]verify.Job) (list []verify.Job, left int) {
	var order []int
	for i := range jobs {
		order = append(order, i)
	}
	sort.Slice(order, func(a, b int) bool {
		x, y := findings[order[a]], findings[order[b]]
		if x.InTest != y.InTest {
			return !x.InTest
		}
		if x.Severity != y.Severity {
			return x.Severity.Rank() > y.Severity.Rank()
		}
		return order[a] < order[b]
	})
	seen, count := map[verify.Job]bool{}, map[string]int{}
	for _, i := range order {
		j := jobs[i]
		if seen[j] {
			continue
		}
		seen[j] = true
		if count[j.RuleID]++; count[j.RuleID] > maxChecksPerRule {
			left++
			continue
		}
		list = append(list, j)
	}
	return list, left
}

// awsPairs matches each AWS access key ID with the nearest secret access key in the same
// file, within 20 lines, and returns the check for both findings.
func awsPairs(findings []scan.Finding) map[int]verify.Job {
	type place struct{ file, commit string }
	secrets := map[place][]int{} // finding indices, by line
	for i, f := range findings {
		if f.RuleID == "aws-secret-access-key" {
			p := place{f.File, f.Commit}
			secrets[p] = append(secrets[p], i)
		}
	}
	for _, s := range secrets {
		sort.SliceStable(s, func(a, b int) bool { return findings[s[a]].Line < findings[s[b]].Line })
	}
	out := map[int]verify.Job{}
	for i, id := range findings {
		if id.RuleID != "aws-access-key-id" || id.Secret == "" {
			continue
		}
		near := secrets[place{id.File, id.Commit}]
		after := sort.Search(len(near), func(k int) bool { return findings[near[k]].Line >= id.Line })
		best, dist := -1, 21
		for _, k := range []int{after - 1, after} {
			if k < 0 || k >= len(near) {
				continue
			}
			d := findings[near[k]].Line - id.Line
			if d < 0 {
				d = -d
			}
			if d < dist {
				best, dist = near[k], d
			}
		}
		if best >= 0 {
			j := verify.Job{RuleID: verify.AWSPair, Key: id.Secret + ":" + findings[best].Secret}
			out[i], out[best] = j, j
		}
	}
	return out
}

// sizeText writes a byte count the way people read it: 5 MiB, 300 KiB or 1000 bytes.
func sizeText(n int64) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}
