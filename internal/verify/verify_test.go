package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fake answers every provider: the client rewrites each request's host to the test server
// and records where it was going.
type fake struct {
	mu   sync.Mutex
	seen []*http.Request
	srv  *httptest.Server
}

func newFake(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*Verifier, *fake) {
	f := &fake{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.seen = append(f.seen, r)
		f.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(f.srv.Close)
	target, _ := url.Parse(f.srv.URL)
	client := f.srv.Client()
	inner := client.Transport
	client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header.Set("X-Original-Host", r.URL.Host)
		r.URL.Host = target.Host
		return inner.RoundTrip(r)
	})
	client.CheckRedirect = noRedirects
	v := New("test")
	v.Client = client
	return v, f
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStatuses(t *testing.T) {
	v, f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("X-Original-Host") == "slack.com":
			if r.Header.Get("Authorization") == "Bearer good" {
				w.Write([]byte(`{"ok":true}`))
			} else {
				w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
			}
		case r.Header.Get("Authorization") == "Bearer good", r.Header.Get("X-Api-Key") == "good":
			w.Write([]byte(`{}`))
		case r.Header.Get("Authorization") == "Bearer flaky":
			w.WriteHeader(503)
		default:
			w.WriteHeader(401)
		}
	})
	ctx := context.Background()
	for _, tc := range []struct {
		rule, key string
		want      Status
		host      string
	}{
		{"github-pat", "good", Live, "api.github.com"},
		{"github-pat", "bad", Rejected, "api.github.com"},
		{"openai-api-key", "flaky", Unknown, "api.openai.com"},
		{"slack-token", "good", Live, "slack.com"},
		{"slack-token", "bad", Rejected, "slack.com"},
		{"anthropic-api-key", "good", Live, "api.anthropic.com"},
	} {
		got := v.Check(ctx, tc.rule, tc.key)
		if got.Status != tc.want || got.Host != tc.host {
			t.Errorf("%s %s: %+v, want %s from %s", tc.rule, tc.key, got, tc.want, tc.host)
		}
	}
	// requests carry the key only in the header, and identify leakhound
	for _, r := range f.seen {
		if strings.Contains(r.URL.String(), "good") || !strings.HasPrefix(r.UserAgent(), "leakhound/") {
			t.Errorf("request %s %s", r.URL, r.UserAgent())
		}
	}
	if r := v.Check(ctx, "aws-access-key-id", "x"); r.Status != Unknown {
		t.Errorf("unsupported rule: %+v", r)
	}
}

func TestNeverFollowsRedirects(t *testing.T) {
	v, f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://attacker.example/steal", http.StatusFound)
	})
	if r := v.Check(context.Background(), "github-pat", "good"); r.Status != Unknown {
		t.Errorf("redirect: %+v", r)
	}
	if len(f.seen) != 1 {
		t.Errorf("%d requests", len(f.seen))
	}
}

func TestWebhookHostIsChecked(t *testing.T) {
	v, f := newFake(t, func(w http.ResponseWriter, r *http.Request) {})
	if r := v.Check(context.Background(), "discord-webhook", "https://evil.example/api/webhooks/1/x"); r.Status != Unknown {
		t.Errorf("%+v", r)
	}
	if r := v.Check(context.Background(), "discord-webhook", "https://discord.com/api/webhooks/1/x"); r.Status != Live {
		t.Errorf("%+v", r)
	}
	if len(f.seen) != 1 || f.seen[0].Method != "GET" {
		t.Errorf("requests: %d", len(f.seen))
	}
}

func TestCheckAllDedupes(t *testing.T) {
	v, f := newFake(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	jobs := []Job{{"github-pat", "a"}, {"github-pat", "a"}, {"npm-token", "b"}, {"jwt", "c"}}
	res := v.CheckAll(context.Background(), jobs)
	if len(f.seen) != 2 || len(res) != 2 || res[Job{"npm-token", "b"}].Status != Rejected {
		t.Errorf("%d requests, %+v", len(f.seen), res)
	}
}
