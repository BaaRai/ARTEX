package notify

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// slackTestURL registers a fake receiver as an allowed Slack webhook host for
// the duration of the test and returns a webhook URL pointing at it. Plain
// httptest servers speak http, so the host is also allowed without TLS; the
// package TestMain already enables loopback delivery.
func slackTestURL(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	host := u.Hostname()
	slackHosts[host] = true
	slackInsecureHosts[host] = true
	t.Cleanup(func() {
		delete(slackHosts, host)
		delete(slackInsecureHosts, host)
	})
	return srv.URL + "/services/T000/B000/XXXX"
}

func TestSlackValidate(t *testing.T) {
	ok := []string{
		"https://hooks.slack.com/services/T000/B000/XXXX",
		"https://hooks.slack-gov.com/services/T000/B000/XXXX",
		"  https://hooks.slack.com/services/T000/B000/XXXX  ", // cfgString trims whitespace
		"https://HOOKS.SLACK.COM/services/T000/B000/XXXX",     // host compared lowercase
	}
	for _, u := range ok {
		if err := (slackChannel{}).Validate(map[string]any{"webhook": u}); err != nil {
			t.Errorf("%q should be accepted, got %v", u, err)
		}
	}
	bad := []string{
		"",
		"http://hooks.slack.com/services/T000/B000/XXXX",
		"https://hooks.slack.com.evil.com/services/T000/B000/XXXX",
		"https://evil.com/services/T000/B000/XXXX",
		"https://hooks.slack.com/other/T000/XXXX",
		"https://user@hooks.slack.com/services/T000/B000/XXXX",
		"not a url XXXX",
	}
	for _, u := range bad {
		err := (slackChannel{}).Validate(map[string]any{"webhook": u})
		if err == nil {
			t.Errorf("%q should be rejected", u)
			continue
		}
		if strings.Contains(err.Error(), "XXXX") {
			t.Errorf("error for %q leaks the secret part of the URL: %v", u, err)
		}
	}
}

func TestSlackDeclaresWebhookAsSecretAndDestination(t *testing.T) {
	c := slackChannel{}
	if got := c.SecretKeys(); len(got) != 1 || got[0] != "webhook" {
		t.Fatalf("SecretKeys = %v, want [webhook]", got)
	}
	if got := c.DestinationKeys(); len(got) != 1 || got[0] != "webhook" {
		t.Fatalf("DestinationKeys = %v, want [webhook]", got)
	}
	if c.DefaultRatePerMin() != 60 {
		t.Fatalf("DefaultRatePerMin = %d, want 60", c.DefaultRatePerMin())
	}
}
