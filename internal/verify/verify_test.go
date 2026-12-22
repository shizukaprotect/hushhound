package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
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
	// requests carry the key only in the header, and identify hushhound
	for _, r := range f.seen {
		if strings.Contains(r.URL.String(), "good") || !strings.HasPrefix(r.UserAgent(), "hushhound/") {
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
	v, f := newFake(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"id":"1"}`)) })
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

// The "get-vanilla" case of AWS's Signature Version 4 test suite.
func TestSignV4TestSuite(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	now, _ := time.Parse("20060102T150405Z", "20150830T123600Z")
	signV4(req, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", now)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestAWSPair(t *testing.T) {
	v, f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Original-Host") != "sts.amazonaws.com" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAGOOD") {
			w.WriteHeader(400)
			return
		}
		if strings.Contains(r.Header.Get("Authorization"), "AKIAGOODKEY/") {
			w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/ci</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`))
			return
		}
		w.WriteHeader(403)
	})
	ctx := context.Background()
	if r := v.Check(ctx, AWSPair, "AKIAGOODKEY:secret"); r.Status != Live {
		t.Errorf("live key: %+v", r)
	}
	if r := v.Check(ctx, AWSPair, "AKIAGOODREVOKED:secret"); r.Status != Rejected {
		t.Errorf("revoked key: %+v", r)
	}
	if r := v.Check(ctx, AWSPair, "ASIATEMP:secret"); r.Status != Unknown {
		t.Errorf("temporary key: %+v", r)
	}
	if len(f.seen) != 2 || f.seen[0].Method != "POST" {
		t.Errorf("%d requests", len(f.seen))
	}
}

func TestHTMLIsNotLive(t *testing.T) {
	v, _ := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>Sign in to the corporate network</body></html>"))
	})
	if r := v.Check(context.Background(), "github-pat", "good"); r.Status != Unknown {
		t.Errorf("captive portal page: %+v", r)
	}
}

func TestLinearBadKey(t *testing.T) {
	v, _ := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		w.Write([]byte(`{"errors":[{"message":"Authentication required, not authenticated","extensions":{"code":"AUTHENTICATION_ERROR"}}]}`))
	})
	if r := v.Check(context.Background(), "linear-api-key", "lin_api_x"); r.Status != Rejected {
		t.Errorf("%+v", r)
	}
}

func TestForbiddenMeansValidOnlyWhereDocumented(t *testing.T) {
	v, _ := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(`{"error":{"type":"permission_error"}}`))
	})
	ctx := context.Background()
	if r := v.Check(ctx, "stripe-secret-key", "rk_live_x"); r.Status != Live {
		t.Errorf("Stripe restricted key without balance access: %+v", r)
	}
	if r := v.Check(ctx, "sendgrid-api-key", "SG.x"); r.Status != Rejected {
		t.Errorf("SendGrid 403: %+v", r)
	}
}
