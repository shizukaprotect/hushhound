// Package verify asks a provider whether a found key still works. It is off unless the user
// passes --verify. Each check is one read-only request to the provider's own HTTPS API,
// carrying the key exactly as the provider expects it; nothing is created, changed or sent,
// and the response body is read only for the few APIs that answer 200 to a bad key.
package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Status is the outcome of a check.
type Status string

const (
	// Live means the provider accepted the key: it must be revoked.
	Live Status = "live"
	// Rejected means the provider refused it: revoked, expired, or valid only somewhere else
	// (a self-hosted GitLab or GitHub Enterprise server). Severity is not lowered for it.
	Rejected Status = "rejected"
	// Unknown means the check could not tell: network error, rate limit, server error.
	Unknown Status = "unknown"
)

// Result is a check's outcome and the host that answered.
type Result struct {
	Status Status
	Host   string
	Detail string
}

type check struct {
	method, url string
	header      func(key string) http.Header
	body        string
	// ok decides 200 responses for APIs that answer 200 to everything (Slack)
	ok func(body []byte) bool
	// endpoint builds the URL from the key, for APIs that put it in the path or that are the
	// key itself (webhooks)
	endpoint func(key string) string
}

func bearer(key string) http.Header { return http.Header{"Authorization": {"Bearer " + key}} }

func basic(user string) func(string) http.Header {
	return func(key string) http.Header {
		r := &http.Request{Header: http.Header{}}
		if user == "" {
			r.SetBasicAuth(key, "")
		} else {
			r.SetBasicAuth(user, key)
		}
		return r.Header
	}
}

func headerKey(name string, extra ...string) func(string) http.Header {
	return func(key string) http.Header {
		h := http.Header{name: {key}}
		for i := 0; i+1 < len(extra); i += 2 {
			h.Set(extra[i], extra[i+1])
		}
		return h
	}
}

var github = check{method: "GET", url: "https://api.github.com/user", header: bearer}

// Every endpoint below was last checked on 2026-12-22 to exist and to refuse a request with
// no key or a made-up one (401, or Slack's {"ok":false}, Discord's 404 "Unknown Webhook",
// Telegram's 401). Stripe and Anthropic could not be reached from that environment; their
// requests follow their API references (GET /v1/balance with the key as the basic-auth user;
// GET /v1/models with x-api-key and anthropic-version: 2023-06-01).
//
// checks maps rule IDs to their provider's check. Only APIs with a read-only identity or
// listing endpoint are here; a key that needs a second value (an AWS secret key needs its key
// ID, a Shopify token its shop) is not checked.
var checks = map[string]check{
	"github-pat":              github,
	"github-fine-grained-pat": github,
	"github-token":            github,
	"gitlab-pat":              {method: "GET", url: "https://gitlab.com/api/v4/user", header: headerKey("Private-Token")},
	"slack-token": {method: "POST", url: "https://slack.com/api/auth.test", header: bearer,
		ok: func(b []byte) bool {
			var r struct{ OK bool }
			return json.Unmarshal(b, &r) == nil && r.OK
		}},
	"discord-webhook":   {method: "GET", endpoint: func(k string) string { return k }}, // GET reads the webhook, never posts
	"stripe-secret-key": {method: "GET", url: "https://api.stripe.com/v1/balance", header: basic("")},
	"openai-api-key":    {method: "GET", url: "https://api.openai.com/v1/models", header: bearer},
	"anthropic-api-key": {method: "GET", url: "https://api.anthropic.com/v1/models", header: headerKey("X-Api-Key", "Anthropic-Version", "2023-06-01")},
	"npm-token":         {method: "GET", url: "https://registry.npmjs.org/-/whoami", header: bearer},
	"sendgrid-api-key":  {method: "GET", url: "https://api.sendgrid.com/v3/scopes", header: bearer},
	"telegram-bot-token": {method: "GET", endpoint: func(k string) string {
		return "https://api.telegram.org/bot" + k + "/getMe"
	}},
	"digitalocean-pat":   {method: "GET", url: "https://api.digitalocean.com/v2/account", header: bearer},
	"huggingface-token":  {method: "GET", url: "https://huggingface.co/api/whoami-v2", header: bearer},
	"groq-api-key":       {method: "GET", url: "https://api.groq.com/openai/v1/models", header: bearer},
	"xai-api-key":        {method: "GET", url: "https://api.x.ai/v1/models", header: bearer},
	"openrouter-api-key": {method: "GET", url: "https://openrouter.ai/api/v1/key", header: bearer},
	"replicate-token":    {method: "GET", url: "https://api.replicate.com/v1/account", header: bearer},
	"notion-token": {method: "GET", url: "https://api.notion.com/v1/users/me", header: func(k string) http.Header {
		h := bearer(k)
		h.Set("Notion-Version", "2022-06-28")
		return h
	}},
	"postman-api-key": {method: "GET", url: "https://api.getpostman.com/me", header: headerKey("X-Api-Key")},
	"mailgun-api-key": {method: "GET", url: "https://api.mailgun.net/v3/domains", header: basic("api")},
	"linear-api-key": {method: "POST", url: "https://api.linear.app/graphql", header: headerKey("Authorization", "Content-Type", "application/json"),
		body: `{"query":"{ viewer { id } }"}`,
		ok: func(b []byte) bool {
			var r struct{ Errors []any }
			return json.Unmarshal(b, &r) == nil && len(r.Errors) == 0
		}},
}

// forbiddenMeansValid lists the providers whose documented errors separate an unknown key
// (401) from a known key that may not do this (403).
var forbiddenMeansValid = map[string]bool{
	"stripe-secret-key": true, "anthropic-api-key": true,
	"gitlab-pat": true, "github-pat": true, "github-fine-grained-pat": true, "github-token": true,
}

// Supported reports whether a job for this rule ID can be checked.
func Supported(ruleID string) bool { _, ok := checks[ruleID]; return ok || ruleID == AWSPair }

// Checkable reports whether findings of a rule can be checked, alone or, for AWS keys, as
// an access key ID and secret key found near each other.
func Checkable(ruleID string) bool {
	return Supported(ruleID) || ruleID == "aws-access-key-id" || ruleID == "aws-secret-access-key"
}

// Rules lists the rule IDs that can be checked.
func Rules() []string {
	var out []string
	for id := range checks {
		out = append(out, id)
	}
	return out
}

// Verifier runs checks. The zero value is not usable; use New.
type Verifier struct {
	Client    *http.Client
	UserAgent string
	Workers   int
}

// New returns a verifier with a 10-second timeout per request.
func New(version string) *Verifier {
	return &Verifier{
		Client:    &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirects},
		UserAgent: "hushhound/" + version + " (+https://github.com/shizukaprotect/hushhound; key check)",
		Workers:   4,
	}
}

// A key goes only to the URL its check names: a redirect could send it elsewhere.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Check asks the provider of ruleID about key.
func (v *Verifier) Check(ctx context.Context, ruleID, key string) Result {
	if ruleID == AWSPair {
		return v.checkAWS(ctx, key)
	}
	c, ok := checks[ruleID]
	if !ok {
		return Result{Status: Unknown, Detail: "no check for this rule"}
	}
	target := c.url
	if c.endpoint != nil {
		target = c.endpoint(key)
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" {
		return Result{Status: Unknown, Detail: "not an https URL"}
	}
	if ruleID == "discord-webhook" && !(u.Host == "discord.com" || u.Host == "discordapp.com" || strings.HasSuffix(u.Host, ".discord.com")) {
		return Result{Status: Unknown, Host: u.Host, Detail: "not a Discord host"}
	}
	var body io.Reader
	if c.body != "" {
		body = strings.NewReader(c.body)
	}
	req, err := http.NewRequestWithContext(ctx, c.method, target, body)
	if err != nil {
		return Result{Status: Unknown, Host: u.Host, Detail: err.Error()}
	}
	if c.header != nil {
		for k, vs := range c.header(key) {
			req.Header[k] = vs
		}
	}
	req.Header.Set("User-Agent", v.UserAgent)
	resp, err := v.Client.Do(req)
	if err != nil {
		return Result{Status: Unknown, Host: u.Host, Detail: "request failed"}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		// Every API here answers in JSON. A 200 with an HTML page is a captive portal or a
		// proxy's login page, not the provider accepting the key.
		if t := strings.TrimSpace(string(b)); !strings.HasPrefix(t, "{") && !strings.HasPrefix(t, "[") {
			return Result{Status: Unknown, Host: u.Host, Detail: "not an API answer"}
		}
		if c.ok != nil && !c.ok(b) {
			return Result{Status: Rejected, Host: u.Host, Detail: "refused"}
		}
		return Result{Status: Live, Host: u.Host, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	case resp.StatusCode == 400 && ruleID == "linear-api-key" && strings.Contains(string(b), "AUTHENTICATION"):
		// Linear answers a bad key with 400 and a GraphQL authentication error
		return Result{Status: Rejected, Host: u.Host, Detail: "HTTP 400"}
	case resp.StatusCode == 403 && forbiddenMeansValid[ruleID]:
		// These APIs answer 401 to a bad key and 403 to a good key that lacks a permission,
		// such as a Stripe restricted key without balance access or a GitLab token without
		// read_user: the key works, so it is live.
		return Result{Status: Live, Host: u.Host, Detail: "HTTP 403: valid key without this permission"}
	case resp.StatusCode == 401 || resp.StatusCode == 403 || (resp.StatusCode == 404 && c.endpoint != nil):
		return Result{Status: Rejected, Host: u.Host, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	return Result{Status: Unknown, Host: u.Host, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
}

// Job is one key to check.
type Job struct{ RuleID, Key string }

// CheckAll checks each distinct (rule, key) once, a few at a time.
func (v *Verifier) CheckAll(ctx context.Context, jobs []Job) map[Job]Result {
	out := map[Job]Result{}
	var todo []Job
	for _, j := range jobs {
		if _, seen := out[j]; !seen && Supported(j.RuleID) {
			out[j] = Result{}
			todo = append(todo, j)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	ch := make(chan Job)
	workers := max(v.Workers, 1)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				r := v.Check(ctx, j.RuleID, j.Key)
				mu.Lock()
				out[j] = r
				mu.Unlock()
			}
		}()
	}
	for _, j := range todo {
		ch <- j
	}
	close(ch)
	wg.Wait()
	return out
}
