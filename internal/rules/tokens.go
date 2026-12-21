package rules

import (
	"fmt"
	"math/rand"
	"regexp"
	"strings"
)

// Most providers now issue tokens with a fixed prefix and a fixed alphabet, which can be matched
// with almost no false positives. Each format below is described once as a sequence of parts;
// the regex and a sample used by the tests are both generated from that description, so every
// rule is tested by construction. Formats were cross-checked against providers' documentation
// and gitleaks' public rule set.

// Part is one piece of a token format: a literal, or a run of characters from an alphabet.
type Part struct {
	lit      string
	class    string // regexp character class body, e.g. "a-f0-9"
	alphabet string // the same characters, spelled out, for generating samples
	min, max int
}

// Lit is a fixed string.
func Lit(s string) Part { return Part{lit: s} }

// Run is n to m characters of a named alphabet.
func Run(alpha string, min, max int) Part {
	a, ok := alphabets[alpha]
	if !ok {
		panic("unknown alphabet " + alpha)
	}
	return Part{class: a[0], alphabet: a[1], min: min, max: max}
}

// N is exactly n characters of a named alphabet.
func N(alpha string, n int) Part { return Run(alpha, n, n) }

var alphabets = map[string][2]string{
	"hex":    {"a-f0-9", "0123456789abcdef"},
	"HEX":    {"A-F0-9", "0123456789ABCDEF"},
	"alnum":  {"A-Za-z0-9", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"},
	"lower":  {"a-z0-9", "abcdefghijklmnopqrstuvwxyz0123456789"},
	"UPPER":  {"A-Z0-9", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"},
	"letter": {"A-Za-z", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
	"digit":  {"0-9", "0123456789"},
	"url":    {"A-Za-z0-9_\\-", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"},
	"b64":    {"A-Za-z0-9+/", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"},
	"bech32": {"02-9ac-hj-np-z", "qpzry9x8gf2tvdw0s3jn54khce6mua7l"},
	"BECH32": {"02-9AC-HJ-NP-Z", "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"},
}

// TokenFormat describes one provider token.
type TokenFormat struct {
	ID, Description string
	Severity        Severity
	Parts           []Part
}

func (t TokenFormat) regex() string {
	var b strings.Builder
	for _, p := range t.Parts {
		if p.lit != "" {
			b.WriteString(regexp.QuoteMeta(p.lit))
			continue
		}
		if p.min == p.max {
			fmt.Fprintf(&b, "[%s]{%d}", p.class, p.min)
		} else {
			fmt.Fprintf(&b, "[%s]{%d,%d}", p.class, p.min, p.max)
		}
	}
	// the token must not be glued to more characters of its own alphabet on either side
	last := t.Parts[len(t.Parts)-1]
	tail := "A-Za-z0-9"
	if last.class != "" {
		tail = last.class
	}
	return `(?:^|[^A-Za-z0-9_\-])(` + b.String() + `)(?:$|[^` + tail + `])`
}

// keyword is the first literal, lowercased, used to skip lines quickly.
func (t TokenFormat) keyword() string {
	for _, p := range t.Parts {
		if p.lit != "" {
			return strings.ToLower(p.lit)
		}
	}
	panic("token format " + t.ID + " has no literal")
}

// Sample returns a string in this format, for tests.
func (t TokenFormat) Sample(seed int64) string {
	r := rand.New(rand.NewSource(seed))
	var b strings.Builder
	for _, p := range t.Parts {
		if p.lit != "" {
			b.WriteString(p.lit)
			continue
		}
		for i := 0; i < p.max; i++ {
			b.WriteByte(p.alphabet[r.Intn(len(p.alphabet))])
		}
	}
	return b.String()
}

// Rule turns the format into a Rule.
func (t TokenFormat) Rule() *Rule {
	return &Rule{ID: t.ID, Description: t.Description, Severity: t.Severity,
		Keywords: []string{t.keyword()}, Regex: regexp.MustCompile(t.regex()), Group: 1}
}

// TokenFormats lists the prefix-based provider tokens. Every format starts with a literal.
func TokenFormats() []TokenFormat {
	h := High
	return []TokenFormat{
		// source hosting and package registries
		{"gitlab-deploy-token", "GitLab deploy token", h, []Part{Lit("gldt-"), N("url", 20)}},
		{"gitlab-runner-token", "GitLab runner authentication token", h, []Part{Lit("glrt-"), N("url", 20)}},
		{"gitlab-pipeline-trigger-token", "GitLab pipeline trigger token", h, []Part{Lit("glptt-"), N("hex", 40)}},
		{"gitlab-feed-token", "GitLab feed token", Medium, []Part{Lit("glft-"), N("url", 20)}},
		{"gitlab-oauth-secret", "GitLab OAuth application secret", h, []Part{Lit("gloas-"), N("url", 64)}},
		{"gitlab-agent-token", "GitLab Kubernetes agent token", h, []Part{Lit("glagent-"), N("url", 50)}},
		{"gitlab-scim-token", "GitLab SCIM token", h, []Part{Lit("glsoat-"), N("url", 20)}},
		{"rubygems-api-key", "RubyGems API key", h, []Part{Lit("rubygems_"), N("hex", 48)}},
		{"clojars-token", "Clojars deploy token", h, []Part{Lit("CLOJARS_"), N("lower", 60)}},
		{"docker-hub-pat", "Docker Hub personal access token", h, []Part{Lit("dckr_pat_"), Run("url", 27, 32)}},
		{"artifactory-reference-token", "JFrog Artifactory reference token", h, []Part{Lit("cmVmd"), N("alnum", 59)}},
		// cloud and infrastructure
		{"digitalocean-pat", "DigitalOcean personal access token", h, []Part{Lit("dop_v1_"), N("hex", 64)}},
		{"digitalocean-oauth-token", "DigitalOcean OAuth token", h, []Part{Lit("doo_v1_"), N("hex", 64)}},
		{"digitalocean-refresh-token", "DigitalOcean refresh token", h, []Part{Lit("dor_v1_"), N("hex", 64)}},
		{"alibaba-access-key-id", "Alibaba Cloud access key ID", h, []Part{Lit("LTAI"), N("alnum", 20)}},
		{"heroku-api-key", "Heroku API key", h, []Part{Lit("HRKU-AA"), N("url", 58)}},
		{"flyio-token", "Fly.io access token", h, []Part{Lit("fo1_"), N("url", 43)}},
		{"vault-service-token", "HashiCorp Vault service token", h, []Part{Lit("hvs."), Run("url", 90, 120)}},
		{"vault-batch-token", "HashiCorp Vault batch token", h, []Part{Lit("hvb."), Run("url", 138, 300)}},
		{"terraform-cloud-token", "Terraform Cloud API token", h, []Part{N("lower", 14), Lit(".atlasv1."), Run("url", 60, 70)}},
		{"pulumi-token", "Pulumi access token", h, []Part{Lit("pul-"), N("hex", 40)}},
		{"doppler-token", "Doppler token", h, []Part{Lit("dp.pt."), N("alnum", 43)}},
		{"planetscale-token", "PlanetScale service token", h, []Part{Lit("pscale_tkn_"), Run("url", 32, 64)}},
		{"planetscale-password", "PlanetScale database password", h, []Part{Lit("pscale_pw_"), Run("url", 32, 64)}},
		{"supabase-token", "Supabase management token", h, []Part{Lit("sbp_"), N("hex", 40)}},
		{"databricks-token", "Databricks API token", h, []Part{Lit("dapi"), N("hex", 32)}},
		{"cloudflare-origin-ca-key", "Cloudflare Origin CA key", h, []Part{Lit("v1.0-"), N("hex", 24), Lit("-"), N("hex", 146)}},
		{"age-secret-key", "age secret key", h, []Part{Lit("AGE-SECRET-KEY-1"), N("BECH32", 58)}},
		{"onepassword-secret-key", "1Password account secret key", h, []Part{Lit("A3-"), N("UPPER", 6), Lit("-"), N("UPPER", 11), Lit("-"), N("UPPER", 5), Lit("-"), N("UPPER", 5), Lit("-"), N("UPPER", 5)}},
		// monitoring and developer tools
		{"grafana-service-account-token", "Grafana service account token", h, []Part{Lit("glsa_"), N("alnum", 32), Lit("_"), N("hex", 8)}},
		{"grafana-cloud-token", "Grafana Cloud token", h, []Part{Lit("glc_"), Run("b64", 32, 400)}},
		{"sentry-user-token", "Sentry user auth token", h, []Part{Lit("sntryu_"), N("hex", 64)}},
		{"new-relic-user-key", "New Relic user API key", h, []Part{Lit("NRAK-"), N("UPPER", 27)}},
		{"dynatrace-token", "Dynatrace API token", h, []Part{Lit("dt0c01."), N("alnum", 24), Lit("."), N("alnum", 64)}},
		{"postman-api-key", "Postman API key", h, []Part{Lit("PMAK-"), N("hex", 24), Lit("-"), N("hex", 34)}},
		{"linear-api-key", "Linear API key", h, []Part{Lit("lin_api_"), N("alnum", 40)}},
		{"prefect-api-key", "Prefect API key", h, []Part{Lit("pnu_"), N("alnum", 36)}},
		{"readme-api-key", "ReadMe API key", h, []Part{Lit("rdme_"), N("lower", 70)}},
		{"infracost-api-key", "Infracost API key", h, []Part{Lit("ico-"), N("alnum", 32)}},
		{"sourcegraph-token", "Sourcegraph access token", h, []Part{Lit("sgp_"), N("hex", 16), Lit("_"), N("hex", 40)}},
		{"figma-pat", "Figma personal access token", h, []Part{Lit("figd_"), Run("url", 38, 48)}},
		{"airtable-pat", "Airtable personal access token", h, []Part{Lit("pat"), N("alnum", 14), Lit("."), N("hex", 64)}},
		{"notion-token", "Notion integration token", h, []Part{Lit("ntn_"), N("digit", 11), N("alnum", 35)}},
		{"typeform-token", "Typeform personal token", h, []Part{Lit("tfp_"), N("url", 59)}},
		// AI providers
		{"huggingface-token", "Hugging Face access token", h, []Part{Lit("hf_"), N("letter", 34)}},
		{"huggingface-org-token", "Hugging Face organization token", h, []Part{Lit("api_org_"), N("letter", 34)}},
		{"perplexity-api-key", "Perplexity API key", h, []Part{Lit("pplx-"), N("alnum", 48)}},
		{"groq-api-key", "Groq API key", h, []Part{Lit("gsk_"), N("alnum", 52)}},
		{"replicate-token", "Replicate API token", h, []Part{Lit("r8_"), N("alnum", 37)}},
		{"xai-api-key", "xAI API key", h, []Part{Lit("xai-"), Run("alnum", 70, 90)}},
		// payments, commerce and messaging
		{"stripe-webhook-secret", "Stripe webhook signing secret", h, []Part{Lit("whsec_"), Run("b64", 32, 64)}},
		{"shopify-access-token", "Shopify access token", h, []Part{Lit("shpat_"), N("hex", 32)}},
		{"shopify-custom-app-token", "Shopify custom app access token", h, []Part{Lit("shpca_"), N("hex", 32)}},
		{"shopify-private-app-token", "Shopify private app access token", h, []Part{Lit("shppa_"), N("hex", 32)}},
		{"shopify-shared-secret", "Shopify shared secret", h, []Part{Lit("shpss_"), N("hex", 32)}},
		{"square-access-token", "Square access token", h, []Part{Lit("sq0atp-"), N("url", 22)}},
		{"square-oauth-secret", "Square OAuth secret", h, []Part{Lit("sq0csp-"), N("url", 43)}},
		{"shippo-live-token", "Shippo live API token", h, []Part{Lit("shippo_live_"), N("hex", 40)}},
		{"duffel-live-token", "Duffel live API token", h, []Part{Lit("duffel_live_"), N("url", 43)}},
		{"easypost-api-key", "EasyPost API key", h, []Part{Lit("EZAK"), N("alnum", 54)}},
		{"brevo-api-key", "Brevo (Sendinblue) API key", h, []Part{Lit("xkeysib-"), N("hex", 64), Lit("-"), N("alnum", 16)}},
		{"slack-app-token", "Slack app-level token", h, []Part{Lit("xapp-"), N("digit", 1), Lit("-"), Run("UPPER", 8, 14), Lit("-"), Run("digit", 10, 16), Lit("-"), Run("lower", 32, 80)}},
		{"scalingo-token", "Scalingo API token", h, []Part{Lit("tk-us-"), N("url", 48)}},
		{"frameio-token", "Frame.io API token", h, []Part{Lit("fio-u-"), N("url", 64)}},
	}
}
