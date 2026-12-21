package scan

import (
	"bufio"
	"bytes"
	"fmt"
	"github.com/shizukaprotect/hushhound/internal/config"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// gitCmd runs git in dir with settings that keep its output machine-readable and stop it from
// running anything configured in the repository (external diff drivers, pagers, textconv).
func gitCmd(dir string, args ...string) *exec.Cmd {
	base := []string{"-C", dir, "-c", "core.quotePath=false", "-c", "diff.external=", "--no-pager"}
	cmd := exec.Command("git", append(base, args...)...)
	cmd.Env = append(cmd.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	return cmd
}

// IsGitRepo reports whether dir is inside a git work tree.
func IsGitRepo(dir string) bool {
	out, err := gitCmd(dir, "rev-parse", "--is-inside-work-tree").Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func gitFiles(root string) ([]string, error) {
	out, err := gitCmd(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		return nil, err
	}
	var files []string
	seen := map[string]bool{}
	for _, f := range bytes.Split(out, []byte{0}) {
		if len(f) > 0 && !seen[string(f)] {
			seen[string(f)] = true
			files = append(files, string(f))
		}
	}
	return files, nil
}

// commitInfo is filled from the header line hushhound asks git log to print.
type commitInfo struct{ hash, author, date string }

// header marks a commit in `git log` output; the NUL bytes cannot occur in diff lines.
const header = "\x00hushhound-commit\x00"

// ScanHistory scans the lines added by every commit reachable from the given revisions
// (default: all branches and tags). Each secret is reported once, at the oldest commit that
// added it, since that is where it leaked.
func (s *Scanner) ScanHistory(repo string, revs []string) ([]Finding, error) {
	args := []string{"log", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
		"--format=%x00hushhound-commit%x00%H%x00%an%x00%aI"}
	if len(revs) == 0 {
		args = append(args, "--all")
	} else {
		args = append(args, revs...)
	}
	args = append(args, "--")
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
		return nil, fmt.Errorf("git log: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	if perr != nil {
		return nil, perr
	}
	// git log prints newest first: keep the last (oldest) sighting of each secret
	byFP := map[string]int{}
	var uniq []Finding
	for _, f := range findings {
		if i, ok := byFP[f.Fingerprint]; ok {
			uniq[i] = f
			continue
		}
		byFP[f.Fingerprint] = len(uniq)
		uniq = append(uniq, f)
	}
	Sort(uniq)
	return uniq, nil
}

// ScanStaged scans what `git commit` is about to record: added lines in the index and the
// names of files being added. This is what the pre-commit hook runs.
func (s *Scanner) ScanStaged(repo string) ([]Finding, error) {
	cmd := gitCmd(repo, "diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--diff-filter=ACMR")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	findings, err := s.scanDiff(bytes.NewReader(out), false)
	if err != nil {
		return nil, err
	}
	names, err := gitCmd(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=A").Output()
	if err != nil {
		return nil, err
	}
	for _, n := range bytes.Split(names, []byte{0}) {
		if len(n) > 0 && !s.Config.AllowedPath(string(n)) {
			findings = append(findings, s.ScanPath(string(n))...)
		}
	}
	Sort(findings)
	return findings, nil
}

// scanDiff reads unified diff output (optionally with commit headers) and scans added lines.
func (s *Scanner) scanDiff(r io.Reader, withCommits bool) ([]Finding, error) {
	br := bufio.NewReaderSize(r, 256*1024)
	var (
		cur      commitInfo
		pem      pemTracker
		file     string
		skip     bool
		inTest   bool
		inHeader bool // between "diff --git" and the first "@@": only here is "+++ " a file name
		newLine  int
		out      []Finding
	)
	for {
		line, err := br.ReadString('\n')
		if line == "" && err != nil {
			if err == io.EOF {
				return out, nil
			}
			return out, err
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case withCommits && strings.HasPrefix(line, header):
			parts := strings.SplitN(strings.TrimPrefix(line, header), "\x00", 3)
			cur = commitInfo{}
			if len(parts) == 3 {
				cur = commitInfo{parts[0], parts[1], parts[2]}
			}
			file, skip, inHeader = "", true, false
		case strings.HasPrefix(line, "diff --git "):
			file, skip, inHeader = "", true, true
			pem.pending = pem.pending[:0]
		case inHeader && strings.HasPrefix(line, "+++ "):
			p := strings.TrimPrefix(line, "+++ ")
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
			skip = s.Config.AllowedPath(file) || config.IsConfigFile(pathBase(file))
			inTest = !s.KeepTestSeverity && IsTestPath(file)
			if !skip && withCommits {
				for _, f := range s.ScanPath(file) {
					out = append(out, withCommit(f, cur))
				}
			}
		case strings.HasPrefix(line, "@@ "):
			newLine, inHeader = hunkStart(line), false
		case !inHeader && strings.HasPrefix(line, "+") && file != "" && !skip:
			pem.next(out, line[1:])
			found := s.scanLine(file, newLine, line[1:], inTest)
			pem.watch(len(out), found)
			for _, f := range found {
				out = append(out, withCommit(f, cur))
			}
			newLine++
		case strings.HasPrefix(line, " "):
			newLine++
		}
		if err == io.EOF {
			return out, nil
		}
	}
}

func withCommit(f Finding, c commitInfo) Finding {
	f.Commit, f.Author, f.Date = c.hash, c.author, c.date
	return f
}

func pathBase(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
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
