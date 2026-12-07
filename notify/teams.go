package notify

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// teamsChannel implements Microsoft Teams through Workflows (Power Automate)
// webhooks, the replacement for the retired Office 365 connector webhooks.
//
// Platform traits:
//   - The webhook URL is the entire credential: its sig query parameter is a
//     signature that lets whoever holds the URL start the flow and post.
//   - Each URL belongs to one flow, created in Teams from a channel's or chat's
//     Workflows menu ("Send webhook alerts to a channel" / "... to a chat"), and
//     the flow decides where the card is posted. The payload cannot pick the
//     destination, so several destinations mean several channel instances.
//   - The trigger answers 202 Accepted once it has taken the request; a flow
//     that fails afterwards (for example, its owner left) is not reported back.
//   - Teams documents about 28 KB per message and about 4 requests per second.
//   - Old Office 365 connector URLs (*.webhook.office.com) and the
//     logic.azure.com Workflows URLs that Microsoft migrated in 2025 are not
//     accepted.
type teamsChannel struct{}

// teamsHostSuffixes are the host suffixes a Workflows webhook may use: each
// Power Platform environment gets its own subdomain, so the host is matched on
// a label boundary rather than exactly. Commercial cloud only. Restricting the
// host keeps a typo or a pasted look-alike URL from sending findings elsewhere.
var teamsHostSuffixes = []string{".environment.api.powerplatform.com"}

// teamsExtraHosts are exact hosts also accepted. It is empty outside tests,
// which add the host of their fake receiver.
var teamsExtraHosts = map[string]bool{}

// teamsInsecureHosts may be reached over plain http and on any port. It is
// empty outside tests, whose httptest receivers do not speak TLS.
var teamsInsecureHosts = map[string]bool{}

// teamsLegacyHostSuffixes are the hosts of webhook URLs Teams no longer issues;
// they get a message that says what to create instead.
var teamsLegacyHostSuffixes = []string{".webhook.office.com", ".logic.azure.com"}

// teamsWebhookPath is the shape of a Workflows webhook path. Some environments
// add segments (such as cu/08) between direct/ and workflows/.
var teamsWebhookPath = regexp.MustCompile(`^/powerautomate/automations/direct/([A-Za-z0-9]+/)*workflows/[A-Za-z0-9]+/triggers/manual/paths/invoke$`)

// teamsQueryKeys are the only query keys a Workflows webhook carries.
var teamsQueryKeys = map[string]bool{"api-version": true, "sp": true, "sv": true, "sig": true}

func (teamsChannel) Kind() string { return KindTeams }

func (teamsChannel) DefaultRatePerMin() int { return 60 }

// The whole URL is the credential and also the destination, like Slack.
func (teamsChannel) SecretKeys() []string { return []string{"webhook"} }

func (teamsChannel) DestinationKeys() []string { return []string{"webhook"} }

func teamsHostAllowed(host string) bool {
	if teamsExtraHosts[host] {
		return true
	}
	for _, s := range teamsHostSuffixes {
		if strings.HasSuffix(host, s) && len(host) > len(s) {
			return true
		}
	}
	return false
}

func teamsLegacyHost(host string) bool {
	for _, s := range teamsLegacyHostSuffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// Validate checks the webhook address. Error messages never echo the URL: its
// query holds the secret.
func (teamsChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing Webhook address")
	}
	u, err := url.Parse(hook)
	if err != nil || u.Host == "" {
		return errors.New("invalid Webhook address: it should look like https://….environment.api.powerplatform.com/powerautomate/...")
	}
	host := strings.ToLower(u.Hostname())
	if strings.ContainsFunc(hook, unicode.IsSpace) {
		return errors.New("invalid Webhook address: it contains whitespace, copy it again from the Teams workflow")
	}
	if u.User != nil {
		return errors.New("invalid Webhook address: user info is not allowed")
	}
	insecure := teamsInsecureHosts[host]
	if u.Scheme != "https" && !(u.Scheme == "http" && insecure) {
		return errors.New("invalid Webhook address: https is required")
	}
	if teamsLegacyHost(host) {
		return errors.New("invalid Webhook address: this is an old-style Teams webhook URL; in Teams, create a Workflows webhook (channel or chat ⋯ → Workflows → \"Send webhook alerts to a channel\") and paste its URL")
	}
	if !teamsHostAllowed(host) {
		return fmt.Errorf("invalid Webhook address: host %q is not a Teams Workflows webhook host (….environment.api.powerplatform.com)", host)
	}
	if p := u.Port(); p != "" && p != "443" && !insecure {
		return errors.New("invalid Webhook address: only port 443 is allowed")
	}
	if u.Fragment != "" || strings.Contains(hook, "#") {
		return errors.New("invalid Webhook address: it should not have a fragment")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return errors.New("invalid Webhook address: the query cannot be parsed, copy it again from the Teams workflow")
	}
	for k := range q {
		if !teamsQueryKeys[k] {
			return errors.New("invalid Webhook address: the query has an unexpected parameter; only api-version, sp, sv and sig are allowed")
		}
	}
	if strings.TrimSpace(q.Get("sig")) == "" {
		return errors.New("invalid Webhook address: the sig parameter is missing, copy the full URL from the Teams workflow")
	}
	if !teamsWebhookPath.MatchString(u.EscapedPath()) {
		return errors.New("invalid Webhook address: the path should look like /powerautomate/automations/direct/workflows/…/triggers/manual/paths/invoke")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Webhook address: %w", err)
	}
	return nil
}

func (c teamsChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	return 0, Permanent(errors.New("not implemented"))
}
