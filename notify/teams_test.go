package notify

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// teamsTestQuery is the query of every test webhook URL. "XXXX" stands for the
// sig secret: tests check that no error ever echoes it.
const teamsTestQuery = "?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=XXXX"

// teamsTestURL registers a fake receiver as an allowed Teams webhook host for
// the duration of the test and returns a Workflows-shaped URL pointing at it.
// Plain httptest servers speak http on a random port, so the host is also
// allowed without TLS and on any port; the package TestMain already enables
// loopback delivery.
func teamsTestURL(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	host := u.Hostname()
	teamsExtraHosts[host] = true
	teamsInsecureHosts[host] = true
	t.Cleanup(func() {
		delete(teamsExtraHosts, host)
		delete(teamsInsecureHosts, host)
	})
	return srv.URL + "/powerautomate/automations/direct/workflows/abc123/triggers/manual/paths/invoke" + teamsTestQuery
}

const teamsGoodHost = "https://default0123abcd.d1.environment.api.powerplatform.com"
const teamsGoodPath = "/powerautomate/automations/direct/workflows/0123abcd/triggers/manual/paths/invoke"

func TestTeamsValidate(t *testing.T) {
	ok := []string{
		teamsGoodHost + ":443" + teamsGoodPath + teamsTestQuery,
		teamsGoodHost + teamsGoodPath + teamsTestQuery,
		teamsGoodHost + ":443/powerautomate/automations/direct/cu/08/workflows/0123abcd/triggers/manual/paths/invoke" + teamsTestQuery,
		"https://DEFAULT0123ABCD.D1.ENVIRONMENT.API.POWERPLATFORM.COM" + teamsGoodPath + teamsTestQuery, // host compared lowercase
		"  " + teamsGoodHost + teamsGoodPath + teamsTestQuery + "  ",                                    // cfgString trims whitespace
		teamsGoodHost + teamsGoodPath + "?sig=XXXX&sv=1.0&sp=%2Ftriggers%2Fmanual%2Frun&api-version=1",  // any query order
	}
	for _, u := range ok {
		if err := (teamsChannel{}).Validate(map[string]any{"webhook": u}); err != nil {
			t.Errorf("%q should be accepted, got %v", u, err)
		}
	}
	bad := []string{
		"",
		"http://default0123abcd.d1.environment.api.powerplatform.com" + teamsGoodPath + teamsTestQuery,
		"https://evil.com" + teamsGoodPath + teamsTestQuery,
		"https://x.environment.api.powerplatform.com.evil.com" + teamsGoodPath + teamsTestQuery,
		"https://environment.api.powerplatform.com" + teamsGoodPath + teamsTestQuery, // no environment label
		"https://user@default0123abcd.d1.environment.api.powerplatform.com" + teamsGoodPath + teamsTestQuery,
		teamsGoodHost + "/powerautomate/automations/direct/work flows/0123abcd/triggers/manual/paths/invoke" + teamsTestQuery,
		"not a url XXXX",
	}
	for _, u := range bad {
		err := (teamsChannel{}).Validate(map[string]any{"webhook": u})
		if err == nil {
			t.Errorf("%q should be rejected", u)
			continue
		}
		if strings.Contains(err.Error(), "XXXX") {
			t.Errorf("error for %q leaks the secret part of the URL: %v", u, err)
		}
	}
}

func TestTeamsValidateRequiresTheWebhookShape(t *testing.T) {
	bad := []string{
		teamsGoodHost + ":8443" + teamsGoodPath + teamsTestQuery,      // port other than 443
		teamsGoodHost + teamsGoodPath + "?api-version=1&sv=1.0&sp=x",  // no sig
		teamsGoodHost + teamsGoodPath + "?api-version=1&sig=&sv=XXXX", // empty sig
		teamsGoodHost + teamsGoodPath + teamsTestQuery + "&x=1",       // unknown key
		teamsGoodHost + teamsGoodPath + teamsTestQuery + "#frag",      // fragment
		teamsGoodHost + teamsGoodPath + "/extra" + teamsTestQuery,     // trailing segment
		teamsGoodHost + "/powerautomate/automations/direct/../workflows/0123abcd/triggers/manual/paths/invoke" + teamsTestQuery,
		teamsGoodHost + "/workflows/0123abcd/triggers/manual/paths/invoke" + teamsTestQuery, // old path shape
		teamsGoodHost + "/powerautomate/automations/direct/workflows/0123abcd/triggers/other/paths/invoke" + teamsTestQuery,
	}
	for _, u := range bad {
		if err := (teamsChannel{}).Validate(map[string]any{"webhook": u}); err == nil {
			t.Errorf("%q should be rejected", u)
		} else if strings.Contains(err.Error(), "XXXX") {
			t.Errorf("error for %q leaks the secret part of the URL: %v", u, err)
		}
	}
}

func TestTeamsValidateRejectsLegacyURLs(t *testing.T) {
	legacy := []string{
		"https://prod-01.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=XXXX",
		"https://contoso.webhook.office.com/webhookb2/a@b/IncomingWebhook/c/XXXX",
	}
	for _, u := range legacy {
		err := (teamsChannel{}).Validate(map[string]any{"webhook": u})
		if err == nil {
			t.Errorf("%q should be rejected", u)
			continue
		}
		if !strings.Contains(err.Error(), "Workflows") {
			t.Errorf("error for an old-style URL should point at Workflows, got %v", err)
		}
		if strings.Contains(err.Error(), "XXXX") {
			t.Errorf("error for %q leaks the secret part of the URL: %v", u, err)
		}
	}
}

func TestTeamsDeclaresWebhookAsSecretAndDestination(t *testing.T) {
	c := teamsChannel{}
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
