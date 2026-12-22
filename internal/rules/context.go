package rules

import (
	"fmt"
	"math/rand"
	"regexp"
	"strings"
)

// Some providers issue keys with no prefix at all: 32 hex characters, a UUID. Such a value is a
// secret only next to the provider's name, as in ASANA_CLIENT_SECRET="…". A ContextFormat
// matches the name, an assignment, then a value of the declared shape. Like TokenFormat, its
// regex and its test sample come from one declaration. The service names and value shapes were
// cross-checked against gitleaks' public rule set (MIT License, Copyright (c) 2019 Zachary Rice).
type ContextFormat struct {
	ID, Description string
	Severity        Severity
	// Names are lowercase words that must appear before the assignment ("asana", "linked_in").
	Names []string
	Value []Part
	// MinEntropy, if set, is the least Shannon entropy (bits per character) the value needs.
	MinEntropy float64
}

// name, then up to 20 identifier characters (_CLIENT_SECRET), quotes, an assignment operator
// (= : := => ?= ||, YAML, JSON, shell, Go, PHP, Ruby, Make), quotes, the value, then its end.
const (
	ctxAssign = `[\w.\-]{0,20}[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}`
	ctxEnd    = `(?:[\x60'"\s;,]|\\[nr]|$)`
)

func (c ContextFormat) regex() string {
	names := make([]string, len(c.Names))
	for i, n := range c.Names {
		names[i] = regexp.QuoteMeta(n)
	}
	var v strings.Builder
	for _, p := range c.Value {
		if p.lit != "" {
			v.WriteString(regexp.QuoteMeta(p.lit))
		} else if p.min == p.max {
			fmt.Fprintf(&v, "[%s]{%d}", p.class, p.min)
		} else {
			fmt.Fprintf(&v, "[%s]{%d,%d}", p.class, p.min, p.max)
		}
	}
	return `(?i)(?:` + strings.Join(names, "|") + `)` + ctxAssign + `(` + v.String() + `)` + ctxEnd
}

// Rule turns the format into a Rule. Placeholders ("changeme", "${X}") never count.
func (c ContextFormat) Rule() *Rule {
	min := c.MinEntropy
	return &Rule{ID: c.ID, Description: c.Description, Severity: c.Severity, Keywords: c.Names,
		// not Generated: DISCORD_PASSWORD="…" of the right length matches too, so each value has
		// to look unguessable by itself
		Regex: regexp.MustCompile(c.regex()), Group: 1,
		Check: func(v string) bool { return !IsPlaceholder(v) && Entropy(v) >= min }}
}

// Sample returns `<name>_key = "<value>"`, for tests.
func (c ContextFormat) Sample(seed int64) (line, value string) {
	r := rand.New(rand.NewSource(seed))
	var b strings.Builder
	for _, p := range c.Value {
		if p.lit != "" {
			b.WriteString(p.lit)
			continue
		}
		for i := 0; i < p.max; i++ {
			b.WriteByte(p.alphabet[r.Intn(len(p.alphabet))])
		}
	}
	return c.Names[0] + `_key = "` + b.String() + `"`, b.String()
}

// ContextFormats lists the keyword-context rules.
func ContextFormats() []ContextFormat {
	return []ContextFormat{
		{"adafruit-api-key", "Adafruit API key", High, []string{"adafruit"}, []Part{Cls(`a-z0-9_-`, 32, 32)}, 0},
		{"adobe-client-id", "Adobe client ID", Medium, []string{"adobe"}, []Part{Cls(`a-f0-9`, 32, 32)}, 2},
		{"airtable-api-key", "Airtable API key", High, []string{"airtable"}, []Part{Cls(`a-z0-9`, 17, 17)}, 0},
		{"algolia-api-key", "Algolia API key", High, []string{"algolia"}, []Part{Cls(`a-z0-9`, 32, 32)}, 0},
		{"alibaba-secret-key", "Alibaba secret key", High, []string{"alibaba"}, []Part{Cls(`a-z0-9`, 30, 30)}, 2},
		{"asana-client-id", "Asana client ID", Medium, []string{"asana"}, []Part{Cls(`0-9`, 16, 16)}, 0},
		{"asana-client-secret", "Asana client secret", High, []string{"asana"}, []Part{Cls(`a-z0-9`, 32, 32)}, 0},
		{"beamer-api-token", "Beamer API token", High, []string{"beamer"}, []Part{Lit("b_"), Cls(`a-z0-9=_\-`, 44, 44)}, 0},
		{"bitbucket-client-id", "Bitbucket client ID", Medium, []string{"bitbucket"}, []Part{Cls(`a-z0-9`, 32, 32)}, 0},
		{"bitbucket-client-secret", "Bitbucket client secret", High, []string{"bitbucket"}, []Part{Cls(`a-z0-9=_\-`, 64, 64)}, 0},
		{"bittrex-access-key", "Bittrex access key", High, []string{"bittrex"}, []Part{Cls(`a-z0-9`, 32, 32)}, 0},
		{"bittrex-secret-key", "Bittrex secret key", High, []string{"bittrex"}, []Part{Cls(`a-z0-9`, 32, 32)}, 0},
		{"cloudflare-api-key", "Cloudflare API key", High, []string{"cloudflare"}, []Part{Cls(`a-z0-9_-`, 40, 40)}, 2},
		{"cloudflare-global-api-key", "Cloudflare global API key", High, []string{"cloudflare"}, []Part{Cls(`a-f0-9`, 37, 37)}, 2},
		{"codecov-access-token", "Codecov access token", High, []string{"codecov"}, []Part{Cls(`a-z0-9`, 32, 32)}, 0},
		{"coinbase-access-token", "Coinbase access token", High, []string{"coinbase"}, []Part{Cls(`a-z0-9_-`, 64, 64)}, 0},
		{"confluent-access-token", "Confluent access token", High, []string{"confluent"}, []Part{Cls(`a-z0-9`, 16, 16)}, 0},
		{"confluent-secret-key", "Confluent secret key", High, []string{"confluent"}, []Part{Cls(`a-z0-9`, 64, 64)}, 0},
		{"contentful-delivery-api-token", "Contentful delivery API token", High, []string{"contentful"}, []Part{Cls(`a-z0-9=_\-`, 43, 43)}, 0},
		{"datadog-access-token", "Datadog access token", High, []string{"datadog"}, []Part{Cls(`a-z0-9`, 40, 40)}, 0},
		{"defined-networking-api-token", "Defined Networking API token", High, []string{"dnkey"}, []Part{Lit("dnkey-"), Cls(`A-Za-z0-9=_\-`, 26, 26), Lit("-"), Cls(`A-Za-z0-9=_\-`, 52, 52)}, 0},
		{"discord-api-token", "Discord API token", High, []string{"discord"}, []Part{Cls(`a-f0-9`, 64, 64)}, 0},
		{"discord-client-id", "Discord client ID", Medium, []string{"discord"}, []Part{Cls(`0-9`, 18, 18)}, 2},
		{"discord-client-secret", "Discord client secret", High, []string{"discord"}, []Part{Cls(`a-z0-9=_\-`, 32, 32)}, 2},
		{"droneci-access-token", "Drone CI access token", High, []string{"droneci"}, []Part{Cls(`a-z0-9`, 32, 32)}, 0},
		{"dropbox-api-token", "Dropbox API token", High, []string{"dropbox"}, []Part{Cls(`a-z0-9`, 15, 15)}, 0},
		{"dropbox-long-lived-api-token", "Dropbox long lived API token", High, []string{"dropbox"}, []Part{Cls(`a-z0-9`, 11, 11), Lit("AAAAAAAAAA"), Cls(`a-z0-9\-_=`, 43, 43)}, 0},
		{"facebook-app-secret", "Facebook secret", High, []string{"facebook"}, []Part{Cls(`a-f0-9`, 32, 32)}, 3},
		{"fastly-api-token", "Fastly API token", High, []string{"fastly"}, []Part{Cls(`a-z0-9=_\-`, 32, 32)}, 0},
		{"finicity-api-token", "Finicity API token", High, []string{"finicity"}, []Part{Cls(`a-f0-9`, 32, 32)}, 0},
		{"finicity-client-secret", "Finicity client secret", High, []string{"finicity"}, []Part{Cls(`a-z0-9`, 20, 20)}, 0},
		{"finnhub-access-token", "Finnhub access token", High, []string{"finnhub"}, []Part{Cls(`a-z0-9`, 20, 20)}, 0},
		{"flickr-access-token", "Flickr access token", High, []string{"flickr"}, []Part{Cls(`a-z0-9`, 32, 32)}, 0},
		{"freshbooks-access-token", "FreshBooks access token", High, []string{"freshbooks"}, []Part{Cls(`a-z0-9`, 64, 64)}, 0},
		{"gitter-access-token", "Gitter access token", High, []string{"gitter"}, []Part{Cls(`a-z0-9_-`, 40, 40)}, 0},
		{"gocardless-api-token", "GoCardless API token", High, []string{"gocardless"}, []Part{Lit("live_"), Cls(`a-z0-9\-_=`, 40, 40)}, 0},
		{"hubspot-api-key", "HubSpot API key", High, []string{"hubspot"}, []Part{Cls(`0-9A-F`, 8, 8), Lit("-"), Cls(`0-9A-F`, 4, 4), Lit("-"), Cls(`0-9A-F`, 4, 4), Lit("-"), Cls(`0-9A-F`, 4, 4), Lit("-"), Cls(`0-9A-F`, 12, 12)}, 0},
		{"intercom-api-key", "Intercom API key", High, []string{"intercom"}, []Part{Cls(`a-z0-9=_\-`, 60, 60)}, 0},
		{"jfrog-api-key", "JFrog API key", High, []string{"jfrog", "artifactory", "bintray", "xray"}, []Part{Cls(`a-z0-9`, 73, 73)}, 0},
		{"jfrog-identity-token", "JFrog identity token", High, []string{"jfrog", "artifactory", "bintray", "xray"}, []Part{Cls(`a-z0-9`, 64, 64)}, 0},
		{"kraken-access-token", "Kraken access token", High, []string{"kraken"}, []Part{Cls(`a-z0-9\/=_\+\-`, 80, 90)}, 0},
		{"kucoin-access-token", "KuCoin access token", High, []string{"kucoin"}, []Part{Cls(`a-f0-9`, 24, 24)}, 0},
		{"kucoin-secret-key", "KuCoin secret key", High, []string{"kucoin"}, []Part{Cls(`0-9a-f`, 8, 8), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 12, 12)}, 0},
		{"launchdarkly-access-token", "LaunchDarkly access token", High, []string{"launchdarkly"}, []Part{Cls(`a-z0-9=_\-`, 40, 40)}, 0},
		{"linear-client-secret", "Linear client secret", High, []string{"linear"}, []Part{Cls(`a-f0-9`, 32, 32)}, 2},
		{"linkedin-client-id", "LinkedIn client ID", Medium, []string{"linkedin", "linked_in", "linked-in"}, []Part{Cls(`a-z0-9`, 14, 14)}, 2},
		{"linkedin-client-secret", "LinkedIn client secret", High, []string{"linkedin", "linked_in", "linked-in"}, []Part{Cls(`a-z0-9`, 16, 16)}, 2},
		{"lob-api-key", "Lob API key", High, []string{"lob"}, []Part{Lit("live_"), Cls(`a-f0-9`, 35, 35)}, 0},
		{"looker-client-id", "Looker client ID", Medium, []string{"looker"}, []Part{Cls(`a-z0-9`, 20, 20)}, 0},
		{"looker-client-secret", "Looker client secret", High, []string{"looker"}, []Part{Cls(`a-z0-9`, 24, 24)}, 0},
		{"mailgun-pub-key", "Mailgun pub key", Medium, []string{"mailgun"}, []Part{Lit("pubkey-"), Cls(`a-f0-9`, 32, 32)}, 0},
		{"mailgun-signing-key", "Mailgun signing key", High, []string{"mailgun"}, []Part{Cls(`a-h0-9`, 32, 32), Lit("-"), Cls(`a-h0-9`, 8, 8), Lit("-"), Cls(`a-h0-9`, 8, 8)}, 0},
		{"mattermost-access-token", "Mattermost access token", High, []string{"mattermost"}, []Part{Cls(`a-z0-9`, 26, 26)}, 0},
		{"messagebird-api-token", "MessageBird API token", High, []string{"messagebird", "message_bird", "message-bird"}, []Part{Cls(`a-z0-9`, 25, 25)}, 0},
		{"messagebird-client-id", "MessageBird client ID", Medium, []string{"messagebird", "message_bird", "message-bird"}, []Part{Cls(`0-9a-f`, 8, 8), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 12, 12)}, 0},
		{"netlify-access-token", "Netlify access token", High, []string{"netlify"}, []Part{Cls(`a-z0-9=_\-`, 40, 46)}, 0},
		{"new-relic-user-api-id", "New Relic user API ID", Medium, []string{"new-relic", "newrelic", "new_relic"}, []Part{Cls(`a-z0-9`, 64, 64)}, 0},
		{"nytimes-access-token", "New York Times access token", High, []string{"nytimes", "new-york-times", "newyorktimes"}, []Part{Cls(`a-z0-9=_\-`, 32, 32)}, 0},
		{"plaid-api-token", "Plaid API token", High, []string{"plaid"}, []Part{Lit("access-production-"), Cls(`0-9a-f`, 8, 8), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 12, 12)}, 0},
		{"plaid-client-id", "Plaid client ID", Medium, []string{"plaid"}, []Part{Cls(`a-z0-9`, 24, 24)}, 3.5},
		{"plaid-secret-key", "Plaid secret key", High, []string{"plaid"}, []Part{Cls(`a-z0-9`, 30, 30)}, 3.5},
		{"rapidapi-access-token", "RapidAPI access token", High, []string{"rapidapi"}, []Part{Cls(`a-z0-9_-`, 50, 50)}, 0},
		{"sendbird-access-id", "Sendbird access ID", Medium, []string{"sendbird"}, []Part{Cls(`0-9a-f`, 8, 8), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 12, 12)}, 0},
		{"sendbird-access-token", "Sendbird access token", High, []string{"sendbird"}, []Part{Cls(`a-f0-9`, 40, 40)}, 0},
		{"sentry-access-token", "Sentry access token", High, []string{"sentry"}, []Part{Cls(`a-f0-9`, 64, 64)}, 3},
		{"sidekiq-secret", "Sidekiq secret", High, []string{"bundle_enterprise__contribsys__com", "bundle_gems__contribsys__com"}, []Part{Cls(`a-f0-9`, 8, 8), Lit(":"), Cls(`a-f0-9`, 8, 8)}, 0},
		{"squarespace-access-token", "Squarespace access token", High, []string{"squarespace"}, []Part{Cls(`0-9a-f`, 8, 8), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 4, 4), Lit("-"), Cls(`0-9a-f`, 12, 12)}, 0},
		{"travisci-access-token", "Travis CI access token", High, []string{"travis"}, []Part{Cls(`a-z0-9`, 22, 22)}, 0},
		{"twitch-api-token", "Twitch API token", High, []string{"twitch"}, []Part{Cls(`a-z0-9`, 30, 30)}, 0},
		{"twitter-access-secret", "Twitter access secret", High, []string{"twitter"}, []Part{Cls(`a-z0-9`, 45, 45)}, 0},
		{"twitter-access-token", "Twitter access token", High, []string{"twitter"}, []Part{Cls(`0-9`, 15, 25), Lit("-"), Cls(`a-zA-Z0-9`, 20, 40)}, 0},
		{"twitter-api-key", "Twitter API key", High, []string{"twitter"}, []Part{Cls(`a-z0-9`, 25, 25)}, 0},
		{"twitter-api-secret", "Twitter API secret", High, []string{"twitter"}, []Part{Cls(`a-z0-9`, 50, 50)}, 0},
		{"yandex-aws-access-token", "Yandex AWS access token", High, []string{"yandex"}, []Part{Lit("YC"), Cls(`a-zA-Z0-9_\-`, 38, 38)}, 0},
		{"zendesk-secret-key", "Zendesk secret key", High, []string{"zendesk"}, []Part{Cls(`a-z0-9`, 40, 40)}, 0},
	}
}
