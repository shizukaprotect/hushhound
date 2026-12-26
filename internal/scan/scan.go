// Package scan finds secrets in files, in a git repository's history and in staged changes.
package scan

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/shizukaprotect/hushhound/internal/config"
	"github.com/shizukaprotect/hushhound/internal/ml"
	"github.com/shizukaprotect/hushhound/internal/rules"
)

// AllowMarker on a line (in any comment style) silences findings on that line.
const AllowMarker = "hushhound:allow"

func allowed(line string) bool {
	return strings.Contains(line, AllowMarker)
}

// DefaultMaxFileSize skips files larger than this (minified bundles, data dumps).
const DefaultMaxFileSize = 5 << 20

// Finding is one detected secret. Secret holds the raw value only until Redact is called;
// every output path redacts first.
type Finding struct {
	RuleID      string         `json:"rule"`
	Description string         `json:"description"`
	Severity    rules.Severity `json:"severity"`
	File        string         `json:"file"`
	Line        int            `json:"line,omitempty"`
	Column      int            `json:"column,omitempty"`
	Secret      string         `json:"secret"`
	Fingerprint string         `json:"fingerprint"`
	// Occurrences counts how often the same secret appears in this file (reported once, at
	// its first line); 0 or 1 means once.
	Occurrences int `json:"occurrences,omitempty"`
	// Lines lists every line of the file where the secret appears, when it appears more than
	// once: removing it means editing all of them.
	Lines []int `json:"lines,omitempty"`
	// InTest is set when the file looks like test code or test data; the severity was then
	// lowered to low (except for checksum-verified tokens, which are real wherever they are).
	InTest bool `json:"in_test,omitempty"`
	// Confidence is the classifier's probability for ml-secret findings.
	Confidence float64 `json:"confidence,omitempty"`
	// Encoding says how the secret was hidden: base64, or split for "abc" + "def".
	Encoding string `json:"encoding,omitempty"`
	// Verification is the provider's answer with --verify: live, rejected or unknown.
	Verification string  `json:"verification,omitempty"`
	VerifiedBy   string  `json:"verified_by,omitempty"`
	encoded      string  // the text as it appears on the line, when Encoding is set
	start        int     // byte offset on the line, or -1 if the value is not there as such
	key          string  // a hash of the value, for telling repeats apart; never written out
	strong       bool    // nobody can guess the value, so its hash may be its fingerprint
	peers        *[]peer // if not strong: all findings in the same place, this one included
	name         string  // the name the value is assigned to, such as API_KEY, if it has one
	Commit       string  `json:"commit,omitempty"`
	Author       string  `json:"author,omitempty"`
	Date         string  `json:"date,omitempty"`
}

// valueKey identifies a value so that repeats of it are reported once. It stays in memory:
// a hash of a weak password can be reversed by trying guesses, so what is written out (output,
// baselines, SARIF) depends on it only for values nobody can guess; see assignFingerprints.
func valueKey(ruleID, secret string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + secret))
	return string(sum[:16])
}

// FingerprintVersion is the scheme of Finding.Fingerprint and of baseline files.
const FingerprintVersion = 3

// assignFingerprints gives each finding its Fingerprint. There are two kinds:
//
//   - A generated value (a provider's token, a private key, a long random string) is
//     identified by a hash of the rule, the file and the value. Nobody can guess such a value,
//     so the hash gives nothing away, and another value is always another finding.
//   - A value a person may have chosen is identified by where it is, since a hash of it could be
//     reversed by trying likely passwords: the rule, the file, the name it is assigned to, and
//     which finding with those it is, counted from the top. Findings that share a place know
//     each other as peers, for Filter.
func assignFingerprints(fs []Finding) {
	order := make([]int, len(fs))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := fs[order[a]], fs[order[b]]
		if x.Line != y.Line {
			return x.Line < y.Line
		}
		return x.Column < y.Column
	})
	places := map[string]*[]peer{}
	for _, i := range order {
		f := &fs[i]
		f.peers = nil
		if f.strong {
			f.Fingerprint = fingerprint("value", f.RuleID, f.File, f.key)
			continue
		}
		place := f.RuleID + "\x00" + f.File + "\x00" + f.name
		if places[place] == nil {
			places[place] = &[]peer{}
		}
		f.peers = places[place]
		f.Fingerprint = fingerprint("place", place, itoa(len(*f.peers)+1))
		*f.peers = append(*f.peers, peer{f.Fingerprint, f.Severity})
	}
}

// peer is a finding that shares a place with another.
type peer struct {
	fingerprint string
	severity    rules.Severity
}

func fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte("hushhound/3\x00" + strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:12])
}

// identifier is a name such as API_KEY, db.password or x-api-key.
var identifier = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.\-]*$`)

// nameWindow is how far before a value its name may start: a name has at most 64 characters.
const nameWindow = 128

// nameBefore returns the name assigned the value starting at byte start of line: the word
// before it, past quotes and operators (API_KEY = "…", "password": "…", --token …). A word
// that looks random could be a secret itself, so it is left out, as is one that has to do with
// another value on the line.
func nameBefore(line string, start int, found *spanSet) string {
	from := max(0, start-nameWindow)
	prefix := strings.TrimRight(line[from:start], " \t\"'`=:,([{<>$&|;")
	name := identifier.FindString(prefix)
	if len(name) == 0 || len(name) > 64 || rules.LooksRandom(name) {
		return ""
	}
	end := from + len(prefix)
	if found.exact != nil {
		if found.exact[name] || found.touches(end-len(name), end) {
			return ""
		}
	} else if found.related(name, end-len(name)) {
		return ""
	}
	return name
}

// setNames records, for findings on line, the name each value is assigned to.
func setNames(line string, fs []Finding) {
	if len(fs) == 0 {
		return
	}
	found := newSpanSet(fs)
	for i := range fs {
		if start := fs[i].start; start >= 0 && start <= len(line) {
			fs[i].name = nameBefore(line, start, found)
		}
	}
}

// Redact keeps the first four characters and the length.
func Redact(s string) string {
	if utf8.RuneCountInString(s) <= 8 {
		return strings.Repeat("*", utf8.RuneCountInString(s))
	}
	r := []rune(s)
	return string(r[:4]) + strings.Repeat("*", 6) + " (" + itoa(len(r)) + " chars)"
}

// Redacted is the finding's secret as reports show it. The first characters of a generated key
// say which key it is and nothing useful about the rest; of a password somebody chose they
// give away a good part, and its length another.
func (f *Finding) Redacted() string {
	if f.Secret == "" || f.strong || f.RuleID == "private-key" || f.RuleID == "putty-private-key" {
		return Redact(f.Secret)
	}
	return "******"
}

// minNamed is how long a value must be to be looked for in names: a short one is in them by chance.
const minNamed = 12

// NamedSecret is a secret that is part of a file's or an author's name, and what to show there.
type NamedSecret struct{ secret, shown string }

// NamedSecrets returns the secrets among fs that occur in the file or author name of any of
// them. Call it before leaving out findings, since a name may hold the secret of one left out.
func NamedSecrets(fs []Finding) []NamedSecret {
	// all names, each once, and the starts of what they contain, so that the time does not grow
	// with names times secrets
	var all strings.Builder
	seen, starts := map[string]bool{}, map[string]bool{}
	for i := range fs {
		for _, name := range []string{fs[i].File, fs[i].Author} {
			if seen[name] {
				continue
			}
			seen[name] = true
			all.WriteString(name + "\x00")
			for at := 0; at+minNamed <= len(name); at++ {
				starts[name[at:at+minNamed]] = true
			}
		}
	}
	names := all.String()
	var out []NamedSecret
	done := map[string]bool{}
	for i := range fs {
		s := fs[i].Secret
		if len(s) < minNamed || done[s] || !starts[s[:minNamed]] {
			continue
		}
		done[s] = true
		if strings.Contains(names, s) {
			out = append(out, NamedSecret{s, fs[i].Redacted()})
		}
	}
	// a secret that contains another one goes first, or part of it would stay
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].secret) > len(out[j].secret) })
	return out
}

// RedactAll replaces the secrets of findings with what reports may show, also where a file or
// an author is named after one of named.
func RedactAll(fs []Finding, named []NamedSecret) {
	for i := range fs {
		f := &fs[i]
		f.Secret = f.Redacted()
		for _, n := range named {
			f.File = strings.ReplaceAll(f.File, n.secret, n.shown)
			f.Author = strings.ReplaceAll(f.Author, n.secret, n.shown)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// Scanner holds the rules and settings for one run.
type Scanner struct {
	Content     []*rules.Rule
	Paths       []*rules.PathRule
	Config      *config.Config
	MaxFileSize int64
	// KeepTestSeverity turns off lowering the severity of findings in test files.
	KeepTestSeverity bool
	// ML is the classifier for secrets no rule describes; nil turns it off.
	ML *ml.Model
	// NoArchives skips zip, jar, tar and gzip files instead of scanning what they contain.
	NoArchives bool
	// MLAll also reports the classifier's less certain findings, at low severity.
	MLAll bool

	tooLarge atomic.Int64 // files not scanned because of their size
	packed   atomic.Int64 // files compressed in a format hushhound cannot read
	unopened sync.Map     // paths of archives and compressed files that a diff showed
	nested   atomic.Int64 // submodules and other repositories inside the scanned one
	skipped  sync.Map     // paths left out because of allow.paths
	silenced sync.Map     // values left out because of allow.regexes
	marked   atomic.Int64 // lines left out because of allowMarker

	filter   *rules.Prefilter
	mlMarker *rules.Rule
	scratch  sync.Pool // []bool of len(Content), for the prefilter
}

// New builds a scanner from a config (nil = defaults).
func New(cfg *config.Config) (*Scanner, error) {
	if cfg == nil {
		cfg = &config.Config{}
	}
	content, paths, err := cfg.Rules()
	if err != nil {
		return nil, err
	}
	max := cfg.MaxFileSize
	if max <= 0 {
		max = DefaultMaxFileSize
	}
	s := &Scanner{Content: content, Paths: paths, Config: cfg, MaxFileSize: max}
	// The classifier's name words ride along in the rules' keyword automaton as a marker rule,
	// so one pass over the line tells both which rules can match and whether to classify.
	s.mlMarker = &rules.Rule{ID: MLRuleID, Keywords: ml.Keywords()}
	s.filter = rules.NewPrefilter(append(content[:len(content):len(content)], s.mlMarker))
	s.scratch.New = func() any { b := make([]bool, len(content)+1); return &b }
	if !slices.Contains(cfg.Disable, MLRuleID) {
		if s.ML, err = ml.Builtin(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// skipDirs are never descended into when walking a directory without git.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true,
	".terraform": true, ".idea": true, ".vscode": true, ".tox": true, ".mypy_cache": true,
}

// ScanLine returns the findings on one line of text.
func (s *Scanner) ScanLine(file string, lineNo int, line string) []Finding {
	fs := s.scanLine(file, lineNo, line, !s.KeepTestSeverity && IsTestPath(file))
	assignFingerprints(fs)
	return fs
}

// scanLine is ScanLine with the test-file decision already made, once per file.
func (s *Scanner) scanLine(file string, lineNo int, line string, inTest bool) []Finding {
	if len(line) < 8 {
		return nil
	}
	if allowed(line) {
		s.marked.Add(1)
		return nil
	}
	out, mlHit := s.ruleFindings(file, lineNo, line, inTest)
	out = dedupeOverlaps(out)
	out = s.encodedFindings(file, lineNo, line, inTest, out)
	out = append(out, s.joinedFindings(file, lineNo, line, "", inTest, out)...)
	if s.ML != nil && mlHit {
		out = s.classify(file, lineNo, line, inTest, out)
	}
	setNames(line, out)
	return out
}

// ruleFindings runs the content rules whose keywords occur in text, and reports whether the
// classifier's name words occur too.
func (s *Scanner) ruleFindings(file string, lineNo int, text string, inTest bool) ([]Finding, bool) {
	buf := s.scratch.Get().(*[]bool)
	candidates := s.filter.Candidates(text, *buf)
	s.scratch.Put(buf)
	var out []Finding
	mlHit := false
	lower := ""
	if len(text) > rules.LongLine {
		lower = asciiLower(text)
	}
	for _, r := range candidates {
		if r == s.mlMarker {
			mlHit = true
			continue
		}
		cols := columnCounter{text: text}
		for _, m := range r.MatchLong(text, lower) {
			if s.allowedValue(m.Secret) {
				continue
			}
			f := Finding{
				RuleID: r.ID, Description: r.Description, Severity: r.Severity,
				File: file, Line: lineNo, Column: cols.next(m.Start), start: m.Start,
				Secret: m.Secret, key: valueKey(r.ID, m.Secret),
				strong: unguessable(r, m.Secret),
			}
			if inTest && !r.Verified {
				f.Severity, f.InTest = rules.Low, true
			}
			out = append(out, f)
		}
	}
	return out, mlHit
}

// unguessable reports whether a hash of the value can be published; see assignFingerprints.
func unguessable(r *rules.Rule, v string) bool {
	switch {
	case r.ID == "private-key":
		return false // the match is only the header; pemTracker looks at the body
	case r.ID == "slack-token":
		return rules.GeneratedTail(v)
	case r.Generated && len(v) >= 20:
		return !rules.MaybeHash(v) // aws_secret_password_sha1 = "…" looks like an AWS secret key
	}
	return rules.Unguessable(v)
}

// MLRuleID names the classifier's findings; config `disable` turns the classifier off with it.
const MLRuleID = "ml-secret"

// classify adds the values next to secret-looking names that the model judges real and that
// no rule on this line already reported.
func (s *Scanner) classify(file string, lineNo int, line string, inTest bool, out []Finding) []Finding {
	if ml.SkipFile(file) {
		return out
	}
	found := map[string]bool{}
	for _, f := range out {
		found[f.Secret] = true
		if f.encoded != "" {
			found[f.encoded] = true
		}
	}
	for _, c := range ml.Candidates(line) {
		if containsAny(c.Value, found) || overlapsFound(c.Value, found) {
			continue
		}
		// "secret", "changeme", "xxxx" in a test or a tutorial: examples, even in --ml all
		if (inTest || docsFile(file)) && rules.IsPlaceholder(c.Value) {
			continue
		}
		p := s.ML.Score(ml.Features(c, line, file))
		if p < s.ML.Threshold {
			continue
		}
		f := Finding{
			RuleID: MLRuleID, Description: "Secret-looking value (machine-learning classifier)",
			Severity: rules.Low, File: file, Line: lineNo,
			Column: utf8.RuneCountInString(line[:c.Start]) + 1, start: c.Start, Secret: c.Value,
			key: valueKey(MLRuleID, c.Value), strong: rules.Unguessable(c.Value), Confidence: math.Round(p*100) / 100,
		}
		// Medium only for values that look machine-generated, outside docs and comments:
		// password: "secret" in a tutorial is worth a look, not a failed build.
		strong := p >= s.ML.Medium && rules.LooksRandom(c.Value) || p >= pwThr && rules.StrongPassword(c.Value)
		if strong && !rules.IsPlaceholder(c.Value) && !uuid.MatchString(c.Value) && !docsFile(file) && !commentLine(line) {
			f.Severity = rules.Medium
		} else if !s.MLAll {
			continue
		}
		if s.allowedValue(c.Value) { // asked last, to count only what would have been reported
			continue
		}
		if inTest {
			f.Severity, f.InTest = rules.Low, true
		}
		found[c.Value] = true
		out = append(out, f)
	}
	return out
}

// pwThr is the classifier score above which a value that looks like a chosen password (see
// rules.StrongPassword) is reported by default even though it is too short to look random.
// On CredData's development repositories 0.6 to 0.9 scored alike; 0.9 is the cautious end.
const pwThr = 0.9

// uuid values are mostly record IDs; they stay in --ml all, at low severity.
var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func docsFile(file string) bool {
	switch strings.ToLower(path.Ext(file)) {
	case ".md", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm":
		return true
	}
	return false
}

func commentLine(line string) bool {
	t := strings.TrimLeft(line, " \t")
	return strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "--") || strings.HasPrefix(t, ";")
}

// overlapsFound reports whether v lies inside a value a rule already reported.
func overlapsFound(v string, found map[string]bool) bool {
	for k := range found {
		if strings.Contains(k, v) {
			return true
		}
	}
	return false
}

// dedupeOverlaps drops the generic rule where a specific rule already found the same value.
func dedupeOverlaps(fs []Finding) []Finding {
	if len(fs) < 2 {
		return fs
	}
	specific := newSpanSet(specificOnly(fs))
	out := fs[:0]
	for _, f := range fs {
		if f.RuleID == "generic-secret" && specific.within(f.Secret, f.start) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func containsAny(s string, set map[string]bool) bool {
	for k := range set {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// testPath matches test code and test data: folders such as test/, tests/, spec/, testdata/,
// fixtures/, __mocks__/, and file names such as x_test.go, x.test.ts, x.spec.js, test_x.py,
// x_spec.rb, XTest.java (not Latest.java: there the case decides). Secrets there are usually samples, so they are reported as low.
var testPath = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|specs?|testdata|test-data|testing|fixtures?|__fixtures__|test-fixtures|__mocks__|mocks?|e2e)/|` +
	`(_test\.go|\.(test|spec)\.[cm]?[jt]sx?|_test\.py|_spec\.rb|((?-i:Tests?)|(^|[/_.\-])tests?)\.(java|kt|cs|swift|scala)|_test\.(rs|exs?|dart|cc|cpp|c))$|(^|/)test_[^/]+\.py$`)

// IsTestPath reports whether a slash-separated path looks like test code or test data.
func IsTestPath(p string) bool { return testPath.MatchString(p) }

// ScanPath checks a file name against the path rules.
func (s *Scanner) ScanPath(file string) []Finding {
	var out []Finding
	slash := filepath.ToSlash(file)
	for _, r := range s.Paths {
		if r.Pattern.MatchString(slash) && (r.Except == nil || !r.Except.MatchString(slash)) {
			out = append(out, Finding{
				RuleID: r.ID, Description: r.Description, Severity: r.Severity, File: slash,
				Secret: "", key: valueKey(r.ID, slash),
			})
		}
	}
	return out
}

// ScanReader scans text line by line. Binary content (a NUL byte in the first 8 KiB) is skipped.
// readers are reused across files: a fresh 64 kB buffer per file was most of the memory a
// scan allocated.
var readers = sync.Pool{New: func() any { return bufio.NewReaderSize(nil, 64*1024) }}

func (s *Scanner) ScanReader(file string, r io.Reader) ([]Finding, error) {
	br := readers.Get().(*bufio.Reader)
	br.Reset(r)
	defer func() { br.Reset(nil); readers.Put(br) }()
	head, _ := br.Peek(8192)
	if order := utf16Order(head); order != nil {
		raw, rerr := io.ReadAll(io.LimitReader(br, s.MaxFileSize)) // what was read before an error counts
		text := string(raw)
		if bytes.IndexByte(raw, 0) >= 0 {
			text = decodeUTF16(raw, order)
		} else if len(raw) >= 2 {
			// UTF-16 has NUL bytes in every line end and space. Without any, the byte order
			// mark is a decoration on ordinary text.
			text = text[2:]
		}
		fs, err := s.ScanReader(file, strings.NewReader(text))
		if rerr != nil {
			err = rerr
		}
		return fs, err
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, nil
	}
	var raw, prevFound []Finding
	var pem pemTracker
	var prev string
	inTest := !s.KeepTestSeverity && IsTestPath(file)
	for n := 1; ; n++ {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			text := strings.TrimRight(line, "\r\n")
			pem.next(raw, text)
			found := s.scanLine(file, n, text, inTest)
			// "abc" +
			//     "def": a string literal split across two lines
			if continued(prev) && startsQuoted(text) && !allowed(text) {
				joined := s.joinedFindings(file, n-1, prev, text, inTest, append(prevFound, found...))
				setNames(prev, joined)
				found = append(found, joined...)
			}
			pem.watch(len(raw), found, text)
			raw = append(raw, found...)
			prev, prevFound = text, found
		}
		if errors.Is(err, io.EOF) {
			out := dedupeInFile(raw)
			assignFingerprints(out)
			return out, nil
		}
		if err != nil {
			out := dedupeInFile(raw)
			assignFingerprints(out)
			return out, err
		}
	}
}

// Every PEM private key begins with the same line, so its header alone would make all keys one:
// a baseline accepting one key would accept every key, and history would report them as one.
// pemTracker folds the start of the key's body into the finding's key. The first line is not
// enough: in an OpenSSH key it holds only the format and cipher names, the same in every
// unencrypted key.
type pemTracker struct{ pending []pemKey }

type pemKey struct {
	index int // of the finding
	body  string
	seen  int // lines looked at
	data  int // base64 characters among them
}

const (
	pemLines = 6 // lines looked at after the header, "Proc-Type:" and "DEK-Info:" included
	pemData  = 60
	// an OpenSSH key's body starts with this and has its key material only on the second line
	opensshMagic = "b3BlbnNzaC1rZXktdjE"
	opensshData  = 128
)

var pemBase64 = regexp.MustCompile(`[A-Za-z0-9+/=]{40,}`)

// watch records the private-key findings among found, which will start at index base; text is
// the line they are on.
func (p *pemTracker) watch(base int, found []Finding, text string) {
	for i := range found {
		f := &found[i]
		if f.RuleID != "private-key" {
			continue
		}
		k := pemKey{index: base + i}
		if f.Encoding != "" {
			// the whole key is on this line: base64 of a PEM file, as in a Kubernetes secret
			k.fold(f, f.encoded)
			continue // the lines after it are not part of it
		}
		if f.start >= 0 {
			// the whole key on one line, with \n for line ends, as in JSON, or so short that its
			// end is on this line too: the lines after it are not part of it
			rest := text[f.start+len(f.Secret):]
			rest = rest[:min(len(rest), 1024)]
			body, _, ends := strings.Cut(rest, "-----")
			if ends || pemBase64.MatchString(body) {
				k.fold(f, body)
				continue
			}
		}
		// the lines that follow belong to the last header on this one; keeping every header
		// would copy them once for each
		p.pending = append(p.pending[:0], k)
	}
}

// next gives a line after a header to the findings waiting for it.
func (p *pemTracker) next(out []Finding, line string) {
	if len(p.pending) == 0 || strings.TrimSpace(line) == "" {
		return
	}
	if strings.Contains(line, "-----") { // the end of the key, or another one
		p.pending = p.pending[:0]
		return
	}
	line = strings.TrimSpace(line)
	line = line[:min(len(line), 1024)] // enough to tell keys apart
	kept := p.pending[:0]
	for _, k := range p.pending {
		k.seen++
		if k.seen == 1 || pemBase64.MatchString(line) {
			k.fold(&out[k.index], line)
		}
		if k.seen < pemLines {
			kept = append(kept, k)
		}
	}
	p.pending = kept
}

// fold adds text to the key's body and updates the finding.
func (k *pemKey) fold(f *Finding, text string) {
	k.body += "\n" + text
	for _, run := range pemBase64.FindAllString(text, -1) {
		k.data += len(run)
	}
	need := pemData
	if strings.Contains(k.body, opensshMagic) {
		need = opensshData
	}
	f.key, f.strong = valueKey(f.RuleID, f.Secret+k.body), k.data >= need
}

// dedupeInFile reports a secret repeated in one file once, at its first line, with a count and
// the highest severity it has on any line (in a comment the classifier gives it a lower one).
func dedupeInFile(raw []Finding) []Finding {
	var out []Finding
	first := map[string]int{}
	for _, f := range raw {
		if i, ok := first[f.key]; ok {
			if out[i].Occurrences == 0 {
				out[i].Occurrences = 1
				out[i].Lines = []int{out[i].Line}
			}
			out[i].Occurrences++
			if f.Severity.Rank() > out[i].Severity.Rank() {
				out[i].Severity = f.Severity
			}
			if out[i].Lines[len(out[i].Lines)-1] != f.Line {
				out[i].Lines = append(out[i].Lines, f.Line)
			}
			continue
		}
		first[f.key] = len(out)
		out = append(out, f)
	}
	return out
}

// ScanFile scans one file on disk; display is the path shown in findings.
func (s *Scanner) ScanFile(path, display string) ([]Finding, error) {
	fs, err := s.scanFile(path, display)
	assignFingerprints(fs)
	return fs, err
}

func (s *Scanner) scanFile(path, display string) ([]Finding, error) {
	out := s.ScanPath(display)
	info, err := os.Lstat(path)
	if err != nil {
		return out, err
	}
	if info.IsDir() {
		s.nested.Add(1) // git lists a submodule as one entry
	}
	if !info.Mode().IsRegular() {
		return out, nil
	}
	if info.Size() > MaxArchiveSize {
		s.tooLarge.Add(1)
		return out, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	var unreadable error
	if kind := sniff(head[:n]); kind != notArchive && !s.NoArchives {
		more, opened, err := s.scanArchive(f, info.Size(), filepath.ToSlash(display), kind)
		if opened {
			return append(out, more...), err
		}
		// it only starts like an archive: read it as the text it may be, and say so
		unreadable = fmt.Errorf("%s: %w", filepath.ToSlash(display), errUnreadable)
	} else if kind == notArchive && packed(head[:n]) {
		s.packed.Add(1) // and read on: text can start like this, and what is packed is binary
	} else if kind == notArchive && !s.NoArchives && appendedZip(f, info.Size()) {
		unreadable = fmt.Errorf("%s: %w", filepath.ToSlash(display), errAppended)
	}
	if info.Size() > s.MaxFileSize {
		s.tooLarge.Add(1)
		return out, unreadable
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return out, err
	}
	more, err := s.ScanReader(filepath.ToSlash(display), f)
	if err == nil {
		err = unreadable
	}
	return append(out, more...), err
}

// ListFiles returns the files to scan under root, relative to it. Inside a git work tree it
// asks git (tracked files plus untracked ones that are not ignored); elsewhere it walks the
// directory, skipping dependency and tool folders.
func ListFiles(root string, useGit bool) ([]string, error) {
	files, errs := listFiles(root, useGit)
	if len(files) == 0 && len(errs) > 0 {
		return nil, errs[0]
	}
	return files, nil
}

// listFiles is ListFiles that also returns why some directories could not be read.
func listFiles(root string, useGit bool) (files []string, errs []error) {
	if useGit {
		inside, problem := gitProblem(root)
		if inside {
			files, notes, err := gitFiles(root)
			if err == nil {
				return files, notes
			}
			problem = err
		}
		if problem != nil {
			errs = append(errs, fmt.Errorf("git could not list the files (%w); walked the directory instead, without node_modules, .venv, .vscode and similar folders, even if they are tracked", problem))
		}
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			errs = append(errs, err) // the rest is still scanned
			return nil
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err == nil {
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		errs = append(errs, err)
	}
	return files, errs
}

// ScanDir scans every file ListFiles returns, in parallel. Errors on single files are
// collected rather than stopping the scan.
func (s *Scanner) ScanDir(root string, useGit bool) ([]Finding, []error) {
	files, errs := listFiles(root, useGit)
	var (
		mu       sync.Mutex
		findings []Finding
		wg       sync.WaitGroup
	)
	jobs := make(chan string)
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for rel := range jobs {
				fs, err := s.ScanFile(filepath.Join(root, filepath.FromSlash(rel)), rel)
				mu.Lock()
				findings = append(findings, fs...)
				// a file git still tracks may have been deleted from the work tree
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, err)
				}
				mu.Unlock()
			}
		}()
	}
	for _, f := range files {
		if s.excluded(f) {
			continue
		}
		jobs <- f
	}
	close(jobs)
	wg.Wait()
	Sort(findings)
	return findings, errs
}

// Sort orders findings by file, line and rule so output is stable across runs.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		return a.RuleID < b.RuleID
	})
}

// asciiLower lowers ASCII letters only, so byte offsets stay those of s.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// TooLarge is how many files this scanner left out because they were larger than MaxFileSize
// (or, for archives, MaxArchiveSize).
func (s *Scanner) TooLarge() int64 { return s.tooLarge.Load() }

// Packed is how many files were left out because they are compressed with xz, bzip2, zstd, 7-Zip
// or RAR, which hushhound does not read.
func (s *Scanner) Packed() int64 { return s.packed.Load() }

// Unopened is how many archives and compressed files ScanHistory or ScanStaged came across, by
// path. They read text only.
func (s *Scanner) Unopened() int { return size(&s.unopened) }

// Nested is how many submodules and other repositories inside the scanned one were left out.
func (s *Scanner) Nested() int64 { return s.nested.Load() }

// excluded reports whether allow.paths leaves a path out, and remembers it.
func (s *Scanner) excluded(path string) bool {
	if !s.Config.AllowedPath(path) {
		return false
	}
	s.skipped.Store(path, true)
	return true
}

// allowedValue reports whether allow.regexes leaves a value out, and remembers it.
func (s *Scanner) allowedValue(v string) bool {
	if !s.Config.AllowedSecret(v) {
		return false
	}
	s.silenced.Store(sha256.Sum256([]byte(v)), true)
	return true
}

// Excluded is how many paths allow.paths left out.
func (s *Scanner) Excluded() int { return size(&s.skipped) }

// Silenced is how many different values allow.regexes left out.
func (s *Scanner) Silenced() int { return size(&s.silenced) }

// Marked is how many lines a hushhound:allow comment left out.
func (s *Scanner) Marked() int64 { return s.marked.Load() }

func size(m *sync.Map) int {
	n := 0
	m.Range(func(any, any) bool { n++; return true })
	return n
}

// utf16Order tells UTF-16 text from binary: a byte order mark, or, without one, text whose
// every other byte is NUL, as ASCII looks in UTF-16. It returns nil for anything else.
func utf16Order(head []byte) func([]byte) uint16 {
	le := func(b []byte) uint16 { return uint16(b[0]) | uint16(b[1])<<8 }
	be := func(b []byte) uint16 { return uint16(b[1]) | uint16(b[0])<<8 }
	switch {
	case len(head) >= 2 && head[0] == 0xFF && head[1] == 0xFE:
		return le
	case len(head) >= 2 && head[0] == 0xFE && head[1] == 0xFF:
		return be
	}
	n := len(head) &^ 1
	if n < 16 {
		return nil
	}
	var zeroEven, zeroOdd int
	for i := 0; i < n; i += 2 {
		if head[i] == 0 {
			zeroEven++
		}
		if head[i+1] == 0 {
			zeroOdd++
		}
	}
	pairs := n / 2
	switch {
	case zeroOdd*10 >= pairs*9 && zeroEven == 0:
		return le
	case zeroEven*10 >= pairs*9 && zeroOdd == 0:
		return be
	}
	return nil
}

// decodeUTF16 returns UTF-16 as UTF-8, without a byte order mark.
func decodeUTF16(raw []byte, order func([]byte) uint16) string {
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		units = append(units, order(raw[i:i+2]))
	}
	if len(units) > 0 && units[0] == 0xFEFF {
		units = units[1:]
	}
	return string(utf16.Decode(units))
}
