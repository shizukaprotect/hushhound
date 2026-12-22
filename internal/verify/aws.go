package verify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// AWSPair is the pseudo-rule for an access key ID checked together with its secret key: AWS
// cannot check either half alone. Key is "AKIA…:secret".
const AWSPair = "aws-access-key-pair"

// awsNow is replaced in tests.
var awsNow = time.Now

// checkAWS calls STS GetCallerIdentity, which needs no permissions and changes nothing: it
// only answers which account and user the key belongs to.
func (v *Verifier) checkAWS(ctx context.Context, pair string) Result {
	const host = "sts.amazonaws.com"
	id, secret, ok := strings.Cut(pair, ":")
	if !ok {
		return Result{Status: Unknown, Detail: "no secret key"}
	}
	body := "Action=GetCallerIdentity&Version=2011-06-15"
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+host+"/", strings.NewReader(body))
	if err != nil {
		return Result{Status: Unknown, Host: host, Detail: err.Error()}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set("User-Agent", v.UserAgent)
	if strings.HasPrefix(id, "ASIA") {
		return Result{Status: Unknown, Host: host, Detail: "temporary key: needs its session token"}
	}
	signV4(req, []byte(body), id, secret, "us-east-1", "sts", awsNow().UTC())
	resp, err := v.Client.Do(req)
	if err != nil {
		return Result{Status: Unknown, Host: host, Detail: "request failed"}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == 200:
		var r struct {
			Arn string `xml:"GetCallerIdentityResult>Arn"`
		}
		if xml.Unmarshal(b, &r) != nil || r.Arn == "" {
			return Result{Status: Unknown, Host: host, Detail: "unexpected answer"}
		}
		return Result{Status: Live, Host: host, Detail: "HTTP 200"}
	case resp.StatusCode == 403:
		return Result{Status: Rejected, Host: host, Detail: "HTTP 403"}
	}
	return Result{Status: Unknown, Host: host, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
}

// signV4 adds AWS Signature Version 4 headers to req.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html
func signV4(req *http.Request, body []byte, id, secret, region, service string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	headers := map[string]string{"host": req.Host}
	for k, vs := range req.Header {
		lk := strings.ToLower(k)
		if lk == "x-amz-date" || lk == "content-type" {
			headers[lk] = strings.TrimSpace(strings.Join(vs, ","))
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	bodyHash := sha256.Sum256(body)
	canonical := strings.Join([]string{req.Method, path, req.URL.RawQuery, canonHeaders.String(), signed, hex.EncodeToString(bodyHash[:])}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	ch := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(ch[:])
	k := hmacSHA256([]byte("AWS4"+secret), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+id+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
