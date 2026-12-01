package notify

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// slackChannel implements Slack Incoming Webhooks.
//
// Platform traits:
//   - The webhook URL (https://hooks.slack.com/services/T…/B…/…) is the entire
//     credential: whoever holds it can post. Slack scans for leaked webhook URLs
//     and revokes them.
//   - Each URL is bound to the one destination picked when it was created: a
//     channel or the installer's own direct messages. The payload cannot
//     override the channel, username or icon, so several destinations mean
//     several channel instances.
//   - Slack documents 1 message per second with short bursts; beyond that it
//     answers 429 with Retry-After.
//   - Slack recommends keeping the text field under 4000 characters.
type slackChannel struct{}

// slackHosts are the only hosts a Slack webhook may point at: the commercial
// and the GovSlack endpoint. Restricting the host keeps a typo or a pasted
// look-alike URL from sending findings somewhere else. Tests add the host of
// their fake receiver.
var slackHosts = map[string]bool{
	"hooks.slack.com":     true,
	"hooks.slack-gov.com": true,
}

// slackInsecureHosts may be reached over plain http. It is empty outside
// tests, whose httptest receivers do not speak TLS.
var slackInsecureHosts = map[string]bool{}

func (slackChannel) Kind() string { return KindSlack }

func (slackChannel) DefaultRatePerMin() int { return 60 }

// The whole URL is the credential and also the destination, like WeCom.
func (slackChannel) SecretKeys() []string { return []string{"webhook"} }

func (slackChannel) DestinationKeys() []string { return []string{"webhook"} }

// Validate checks the webhook address. Error messages never echo the URL: its
// path is the secret.
func (slackChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing Webhook address")
	}
	u, err := url.Parse(hook)
	if err != nil || u.Host == "" {
		return errors.New("invalid Webhook address: it should look like https://hooks.slack.com/services/...")
	}
	host := strings.ToLower(u.Hostname())
	if u.User != nil {
		return errors.New("invalid Webhook address: user info is not allowed")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && slackInsecureHosts[host]) {
		return errors.New("invalid Webhook address: https is required")
	}
	if !slackHosts[host] {
		return fmt.Errorf("invalid Webhook address: host %q is not a Slack webhook host (hooks.slack.com)", host)
	}
	if !strings.HasPrefix(u.Path, "/services/") {
		return errors.New("invalid Webhook address: the path should start with /services/")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Webhook address: %w", err)
	}
	return nil
}

func (c slackChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	return 0, Permanent(errors.New("not implemented"))
}
