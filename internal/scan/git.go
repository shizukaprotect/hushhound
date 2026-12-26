package scan

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// gitOverrides are settings a scanned repository's own .git/config must not decide. A clone
// never carries that file, but an unpacked archive or a shared folder does.
var gitOverrides = []string{
	// these name programs that git would run
	"diff.external=",
	"core.fsmonitor=false",
	"log.showSignature=false", // runs gpg.program
	"core.hooksPath=" + os.DevNull,
	"core.commitGraph=false", // a cache in .git that can claim a commit has no parents
	// these would hide changes from the scan or change the format it parses
	"core.quotePath=false",
	"core.bigFileThreshold=512m",
	"diff.noprefix=false",
	"diff.mnemonicPrefix=false",
	"diff.srcPrefix=a/", // git 2.45 and later
	"diff.dstPrefix=b/",
	"diff.relative=false",
	"diff.submodule=short",
	"diff.suppressBlankEmpty=false",
	"i18n.logOutputEncoding=UTF-8",
	"log.showRoot=true",
	"log.diffMerges=first-parent", // what -m means in ScanHistory; before git 2.32 it means every parent
}

// gitCmd runs git in dir with settings that keep its output machine-readable and stop it from
// running anything configured in the repository (external diff drivers, pagers, textconv,
// file system monitors, signature checkers). No transport is allowed either: in a partial
// clone git would otherwise fetch missing objects, through whatever core.sshCommand says.
func gitCmd(dir string, args ...string) *exec.Cmd {
	base := []string{"-C", dir, "--no-pager"}
	for _, o := range gitOverrides {
		base = append(base, "-c", o)
	}
	cmd := exec.Command("git", append(base, args...)...)
	cmd.Env = append(cmd.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=",
		"GIT_NO_REPLACE_OBJECTS=1", // refs/replace can show a clean file in place of the real one
		"GIT_GRAFT_FILE=/dev/null", // .git/info/grafts can cut commits off; git knows this name on Windows too
		"LC_ALL=C")                 // messages are compared in gitProblem and gitError
	return cmd
}

// gitProblem reports whether dir is inside a git work tree. If there is a repository that git
// cannot or will not read (another owner, a damaged one), it returns why.
func gitProblem(dir string) (inside bool, problem error) {
	var stderr bytes.Buffer
	cmd := gitCmd(dir, "rev-parse", "--is-inside-work-tree")
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err == nil {
		if strings.TrimSpace(string(out)) == "true" {
			return true, nil
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return false, errors.New("its configuration says that the files here are not its work tree")
		}
		return false, nil // a bare repository
	}
	reason, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(stderr.String()), "fatal: "), "\n")
	if reason == "" {
		reason = err.Error() // git is not installed
	}
	if _, serr := os.Lstat(filepath.Join(dir, ".git")); serr != nil && (stderr.Len() == 0 || strings.Contains(reason, "not a git repository")) {
		return false, nil // a plain directory
	}
	return false, errors.New(reason)
}

// CheckRepo returns why git cannot read a repository at dir, bare ones included, or nil. A
// directory owned by somebody else is a repository git refuses to read, and says how to allow.
func CheckRepo(dir string) error {
	var stderr bytes.Buffer
	cmd := gitCmd(dir, "rev-parse", "--git-dir")
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if stderr.Len() == 0 {
			return fmt.Errorf("cannot run git: %w", err)
		}
		return fmt.Errorf("git cannot read a repository in %s: %s", dir, strings.TrimPrefix(strings.TrimSpace(stderr.String()), "fatal: "))
	}
	return nil
}

// TopLevel returns the root of the work tree dir is in, or "".
func TopLevel(dir string) string {
	out, err := gitCmd(dir, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(out), "\r\n")
}

// revisionOptions are the git log options that choose commits. Any other could change the
// output hushhound reads: --output=file would send it to a file and leave nothing to scan.
var revisionOptions = map[string]bool{
	"--all": true, "--branches": true, "--tags": true, "--remotes": true, "--glob": true,
	"--exclude": true, "--not": true, "--reflog": true, "--since": true, "--after": true,
	"--until": true, "--before": true, "--author": true, "--committer": true, "--grep": true,
	"--max-count": true, "-n": true, "--skip": true, "--first-parent": true, "--merges": true,
	"--no-merges": true,
}

// checkRevisions rejects options that do not choose commits.
func checkRevisions(revs []string) error {
	for _, r := range revs {
		if r == "--" {
			return nil // paths follow
		}
		name, _, _ := strings.Cut(r, "=")
		if strings.HasPrefix(r, "-") && !revisionOptions[name] && strings.Trim(r, "-0123456789") != "" {
			return fmt.Errorf("%s is not an option for choosing commits; hushhound's own flags go before the path: hushhound history [flags] [repo] [rev...]", name)
		}
	}
	return nil
}

// IsShallow reports whether the repository is a shallow clone, whose older commits are missing.
func IsShallow(dir string) bool {
	out, err := gitCmd(dir, "rev-parse", "--is-shallow-repository").Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// gitError explains a failed git command.
func gitError(what string, err error, stderr string) error {
	stderr = strings.TrimSpace(stderr)
	if strings.Contains(stderr, "not allowed") && strings.Contains(stderr, "transport") {
		return fmt.Errorf("%s: this is a partial clone with missing objects, and hushhound does not let git download them; run it on a full clone (%s)", what, stderr)
	}
	return fmt.Errorf("%s: %v: %s", what, err, stderr)
}

// Note is an error of ScanDir that is worth knowing but may well be what the user wants.
type Note string

func (n Note) Error() string { return string(n) }

// gitFiles lists the tracked files under root and the untracked ones that are not ignored.
// notes says what was left out that nobody looking at the files would expect.
func gitFiles(root string) (files []string, notes []error, err error) {
	var stderr bytes.Buffer
	cmd := gitCmd(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, gitError("git ls-files", err, stderr.String())
	}
	real, err := filepath.Abs(root) // so that links written as absolute paths compare with it
	if err == nil {
		real, err = filepath.EvalSymlinks(real)
	}
	if err != nil {
		return nil, nil, err
	}
	seen := map[string]bool{}
	inside := map[string]bool{".": true} // by directory
	outside, example := 0, ""
	for _, b := range bytes.Split(out, []byte{0}) {
		f := string(b)
		if len(f) == 0 || seen[f] {
			continue
		}
		seen[f] = true
		dir := path.Dir(f)
		ok, known := inside[dir]
		if !known {
			ok = staysInside(real, dir)
			inside[dir] = ok
		}
		if !ok {
			outside, example = outside+1, f
			continue
		}
		files = append(files, f)
	}
	if outside > 0 {
		notes = append(notes, fmt.Errorf("%d path(s) lead out of the scanned directory, through a link or an edited index, and were not scanned (%s)", outside, example))
	}
	if n := hiddenLocally(root, seen); n > 0 {
		notes = append(notes, Note(fmt.Sprintf("%d untracked file(s) were not scanned because this repository's .git/info/exclude or core.excludesFile hides them", n)))
	}
	return files, notes, nil
}

// staysInside reports whether dir, a slash-separated path git listed, is inside root once links
// are followed. git lists d/key.txt also when d has since become a link to somewhere else.
func staysInside(root, dir string) bool {
	if strings.HasPrefix(dir, "..") && !filepath.IsLocal(filepath.FromSlash(dir)) {
		return false
	}
	p, err := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(dir)))
	if err != nil {
		return true // not there; reading the file will say so
	}
	rel, err := filepath.Rel(root, p)
	return err == nil && filepath.IsLocal(rel)
}

// hiddenLocally counts untracked files that are ignored by settings inside .git rather than by a
// .gitignore everybody can see.
func hiddenLocally(root string, shown map[string]bool) int {
	excludes := false
	set, _ := gitCmd(root, "config", "core.excludesFile").Output()
	own, _ := gitCmd(root, "config", "--global", "--includes", "core.excludesFile").Output()
	if len(set) > 0 && !bytes.Equal(set, own) {
		excludes = true
	} else if out, err := gitCmd(root, "rev-parse", "--git-path", "info/exclude").Output(); err == nil {
		p := strings.TrimRight(string(out), "\r\n")
		if !filepath.IsAbs(p) {
			p = filepath.Join(root, p)
		}
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Size() < 1<<20 {
			data, _ := os.ReadFile(p)
			for _, l := range strings.Split(string(data), "\n") {
				l = strings.TrimSpace(l)
				excludes = excludes || l != "" && l[0] != '#'
			}
		} else if err == nil {
			excludes = true
		}
	}
	if !excludes {
		return 0
	}
	out, err := gitCmd(root, "ls-files", "-z", "--others", "--exclude-per-directory=.gitignore").Output()
	if err != nil {
		return 0
	}
	n := 0
	for _, f := range bytes.Split(out, []byte{0}) {
		if len(f) > 0 && !shown[string(f)] {
			n++
		}
	}
	return n
}

// olderStashes returns the stash entries --all does not reach: refs/stash names only the newest,
// the others are in its reflog.
func olderStashes(repo string) []string {
	out, err := gitCmd(repo, "log", "-g", "-n", "1000", "--format=%H", "refs/stash", "--").Output()
	if err != nil {
		return nil // no stash
	}
	return strings.Fields(string(out))
}

// commitInfo is filled from the header line hushhound asks git log to print.
type commitInfo struct{ hash, author, date string }

// header marks a commit in `git log` output; the NUL bytes cannot occur in diff lines.
const header = "\x00hushhound-commit\x00"

// ScanHistory scans the lines added by every commit reachable from the given revisions
// (default: all branches and tags). Each secret is reported once, at the oldest commit that
// added it, since that is where it leaked; one that is in a test file and elsewhere is reported
// elsewhere, or --min-severity would hide it with the test file. Merges are compared with their first parent, so a
// secret added while resolving a conflict, or sitting in a stash, is found too. --text makes
// git print files it takes for binary; scanDiff does its own check, like a file scan.
func (s *Scanner) ScanHistory(repo string, revs []string) ([]Finding, error) {
	if err := checkRevisions(revs); err != nil {
		return nil, err
	}
	args := []string{"log", "-p", "-m", "--text", "-U2", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
		"--format=%x00hushhound-commit%x00%H%x00%an%x00%aI"}
	if len(revs) == 0 {
		args = append(args, "--all")
		args = append(args, olderStashes(repo)...)
	} else {
		args = append(args, revs...)
	}
	if !slices.Contains(revs, "--") {
		args = append(args, "--")
	}
	cmd := gitCmd(repo, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	findings, perr := s.scanDiff(out, true)
	_, _ = io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		return nil, gitError("git log", err, stderr.String())
	}
	if perr != nil {
		return nil, perr
	}
	// git log prints newest first: keep the last (oldest) sighting of each secret, among those of
	// the highest severity
	byFP := map[string]int{}
	var uniq []Finding
	for _, f := range findings {
		if i, ok := byFP[f.key]; ok {
			if f.Severity.Rank() >= uniq[i].Severity.Rank() {
				uniq[i] = f
			}
			continue
		}
		byFP[f.key] = len(uniq)
		uniq = append(uniq, f)
	}
	assignFingerprints(uniq)
	Sort(uniq)
	return uniq, nil
}

// ScanStaged scans what `git commit` is about to record: added lines in the index and the
// names of files being added. This is what the pre-commit hook runs.
func (s *Scanner) ScanStaged(repo string) ([]Finding, error) {
	cmd := gitCmd(repo, "diff", "--cached", "--text", "-U2", "--no-color", "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	findings, perr := s.scanDiff(out, false)
	_, _ = io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		return nil, gitError("git diff", err, stderr.String())
	}
	if perr != nil {
		return nil, perr
	}
	names, err := gitCmd(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACRT").Output()
	if err != nil {
		return nil, err
	}
	for _, n := range bytes.Split(names, []byte{0}) {
		if len(n) > 0 && !s.excluded(string(n)) {
			findings = append(findings, s.ScanPath(string(n))...)
		}
	}
	assignFingerprints(findings)
	s.placeInIndex(repo, findings)
	Sort(findings)
	return findings, nil
}

// placeInIndex corrects fingerprints that count findings from the top of the file. The staged
// diff holds only added lines, so counting there would give a new password the number of a
// known one. The files as they will be committed are scanned instead.
func (s *Scanner) placeInIndex(repo string, findings []Finding) {
	type id struct{ rule, key string }
	files := map[string]map[id]Finding{}
	for i := range findings {
		f := &findings[i]
		if f.strong || f.Secret == "" {
			continue
		}
		whole, ok := files[f.File]
		if !ok {
			whole = map[id]Finding{}
			files[f.File] = whole
			cmd := gitCmd(repo, "cat-file", "blob", ":0:"+f.File) // :0: so that a name like "1:x" is not taken for a stage
			out, err := cmd.StdoutPipe()
			if err != nil || cmd.Start() != nil {
				continue
			}
			fs, _ := s.ScanReader(f.File, out)
			_, _ = io.Copy(io.Discard, out)
			_ = cmd.Wait()
			for _, w := range fs {
				whole[id{w.RuleID, w.key}] = w
			}
		}
		if w, ok := whole[id{f.RuleID, f.key}]; ok {
			f.Fingerprint, f.peers = w.Fingerprint, w.peers
		}
	}
}

// binaryPeek is how much of a file's added content is checked for a NUL byte, which marks it
// as binary; ScanReader looks at the same amount.
const binaryPeek = 8192

// readLine reads up to and including the next newline, keeping at most max bytes of the line,
// so that a huge binary file printed by --text does not end up in memory.
// cut reports that there was more.
func readLine(br *bufio.Reader, max int) (line string, cut bool, err error) {
	var long []byte
	for {
		part, err := br.ReadSlice('\n')
		if err == nil && long == nil {
			return string(part), false, nil
		}
		cut = cut || len(long)+len(part) > max
		if room := max - len(long); room > 0 {
			long = append(long, part[:min(len(part), room)]...)
		}
		if err != bufio.ErrBufferFull {
			return string(long), cut, err
		}
	}
}

// scanDiff reads unified diff output (optionally with commit headers) and scans added lines.
// The two lines of context around them are not scanned, but complete what an added line is part
// of: a private key whose header did not change, a string literal continued from the line above.
func (s *Scanner) scanDiff(r io.Reader, withCommits bool) ([]Finding, error) {
	br := bufio.NewReaderSize(r, 256*1024)
	var (
		cur      commitInfo
		pem      pemTracker
		key      diffKey
		prev     diffLine
		file     string
		skip     bool
		inTest   bool
		inHeader bool // between "diff --git" and the first "@@": only here is "+++ " a file name
		newLine  int
		out      []Finding
		text     diffText // decodes the current file's added lines
		content  int      // index in out of the current file's first content finding
		fromTop  bool     // the current hunk starts at the file's first line
		nulTop   bool     // so did the one with the first NUL byte
		first    bool     // the next line is the file's first
		mixed    bool     // the current file has NUL bytes, but not at its top
	)
	// dropContent removes what was found in a file that turned out to be binary; the finding on
	// its name stays
	dropContent := func() {
		out = out[:content]
		pem.pending = pem.pending[:0]
		key = diffKey{}
	}
	endHunk := func() {
		if f, ok := key.done(); ok {
			out = append(out, withCommit(f, cur))
		}
		pem.pending = pem.pending[:0]
		prev = diffLine{}
	}
	endFile := func() {
		endHunk()
		if text.undecided() {
			if nulTop {
				dropContent()
			} else {
				out = append(out[:content], sureOnly(out[content:])...)
			}
		}
		text, mixed = diffText{}, false
		content = len(out)
	}
	maxLine := int(min(s.MaxFileSize, MaxArchiveSize))
	for {
		line, cut, err := readLine(br, maxLine)
		if line == "" && err != nil {
			endFile()
			if err == io.EOF {
				return out, nil
			}
			return out, err
		}
		line = strings.TrimSuffix(line, "\n")
		switch {
		case withCommits && strings.HasPrefix(line, header):
			parts := strings.SplitN(strings.TrimPrefix(line, header), "\x00", 3)
			cur = commitInfo{}
			if len(parts) == 3 {
				cur = commitInfo{parts[0], parts[1], parts[2]}
			}
			endFile()
			file, skip, inHeader = "", true, false
		case strings.HasPrefix(line, "diff --git "):
			endFile()
			file, skip, inHeader = "", true, true
			pem.pending = pem.pending[:0]
		case inHeader && strings.HasPrefix(line, "+++ "):
			// git ends a name containing a space with a tab
			p := strings.TrimSuffix(strings.TrimPrefix(line, "+++ "), "\t")
			if p == "/dev/null" {
				file, skip = "", true
				break
			}
			if strings.HasPrefix(p, `"`) {
				if u, err := strconv.Unquote(p); err == nil {
					p = u
				}
			}
			file = strings.TrimPrefix(p, "b/")
			skip = s.excluded(file)
			inTest = !s.KeepTestSeverity && IsTestPath(file)
			if !skip && withCommits {
				for _, f := range s.ScanPath(file) {
					out = append(out, withCommit(f, cur))
				}
			}
			content = len(out)
		case strings.HasPrefix(line, "@@ "):
			endHunk()
			newLine = hunkStart(line)
			fromTop = inHeader && newLine <= 1
			first = fromTop
			if inHeader && !fromTop && !skip && packedNames.MatchString(file) {
				s.unopened.Store(file, true)
			}
			inHeader = false
		case !inHeader && (strings.HasPrefix(line, "+") || strings.HasPrefix(line, " ")) && file != "" && !skip:
			isNew := line[0] == '+'
			if first && startsPacked(line[1:]) {
				s.unopened.Store(file, true)
			}
			first = false
			hadNUL := text.nul
			added, isBinary := text.next(line[1:])
			if text.nul && !hadNUL {
				nulTop = fromTop
			}
			if isBinary && fromTop {
				dropContent()
				skip = true
				break
			}
			if isBinary || mixed && strings.IndexByte(added, 0) >= 0 {
				// The diff starts further down, so this may be a text file that has a NUL byte
				// late in it, which a file scan reads. Leave out this line and unsure findings.
				mixed = true
				out = append(out[:content], sureOnly(out[content:])...)
				pem.pending, key, prev = pem.pending[:0], diffKey{}, diffLine{}
				newLine++
				break
			}
			if cut && isNew {
				s.tooLarge.Add(1)
			}
			added = strings.TrimRight(added, "\r")
			pem.next(out, added)
			var found []Finding
			if isNew {
				found = s.scanLine(file, newLine, added, inTest)
			}
			if f, ok := key.next(added, isNew); ok {
				out = append(out, withCommit(f, cur))
			}
			if isNew {
				found = key.start(found, added, true)
			} else if strings.Contains(added, "PRIVATE KEY") {
				key.start(s.scanLine(file, newLine, added, inTest), added, false)
			}
			if (isNew || prev.isNew) && continued(prev.text) && startsQuoted(added) && !allowed(added) && !allowed(prev.text) {
				joined := s.joinedFindings(file, newLine-1, prev.text, added, inTest, append(prev.found, found...))
				setNames(prev.text, joined)
				found = append(found, joined...)
			}
			if mixed {
				found = sureOnly(found)
			}
			prev = diffLine{added, isNew, found}
			pem.watch(len(out), found, added)
			for _, f := range found {
				out = append(out, withCommit(f, cur))
			}
			newLine++
		}
		if err == io.EOF {
			endFile()
			return out, nil
		}
	}
}

// sureOnly keeps the findings that rest on a format of their own, not on a name nearby.
func sureOnly(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.RuleID != "generic-secret" && f.RuleID != MLRuleID {
			out = append(out, f)
		}
	}
	return out
}

// diffLine is the line before the current one in a hunk.
type diffLine struct {
	text  string
	isNew bool
	found []Finding
}

// diffKey follows a private key through a hunk, to tell whether its data is new. Neither the
// header being new nor its being old says so: replacing a key leaves its BEGIN line as it was,
// and inserting one before another can show up as the new key's data
// followed by the old key's header.
type diffKey struct {
	key       []Finding // the header's finding, if any
	pem       pemTracker
	newHeader bool
	newData   bool
	oldData   bool
}

// start takes the findings on a line, and returns them without the one it will follow.
func (d *diffKey) start(found []Finding, line string, isNew bool) []Finding {
	for i, f := range found {
		if f.RuleID != "private-key" || f.Encoding != "" {
			continue
		}
		key := []Finding{f}
		var pem pemTracker
		pem.watch(0, key, line)
		if len(pem.pending) > 0 { // else the whole key is on this line
			*d = diffKey{key: key, pem: pem, newHeader: isNew}
			return append(found[:i:i], found[i+1:]...)
		}
	}
	return found
}

// next takes the line after the header, and returns the finding if the key ends there.
func (d *diffKey) next(line string, isNew bool) (Finding, bool) {
	if d.key == nil {
		return Finding{}, false
	}
	if strings.Contains(line, "-----") {
		return d.done()
	}
	if pemBase64.MatchString(line) {
		d.newData = d.newData || isNew
		d.oldData = d.oldData || !isNew
	}
	d.pem.next(d.key, line)
	return Finding{}, false
}

func (d *diffKey) done() (f Finding, ok bool) {
	if d.key != nil && (d.newData || d.newHeader && !d.oldData) {
		f, ok = d.key[0], true
	}
	*d = diffKey{}
	return f, ok
}

func withCommit(f Finding, c commitInfo) Finding {
	f.Commit, f.Author, f.Date = c.hash, c.author, c.date
	return f
}

// hunkStart parses the new-file start line from "@@ -a,b +c,d @@".
func hunkStart(h string) int {
	i := strings.Index(h, " +")
	if i < 0 {
		return 0
	}
	rest := h[i+2:]
	end := strings.IndexAny(rest, ", ")
	if end < 0 {
		end = len(rest)
	}
	n, err := strconv.Atoi(rest[:end])
	if err != nil || n < 0 {
		return 0
	}
	return n
}
