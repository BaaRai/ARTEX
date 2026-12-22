package notify

import (
	"strings"
	"testing"
)

// A finding summary is captured target text. Rendered as-is, a credential in it
// goes out to Slack, Feishu, SMTP or a webhook verbatim; scrubbed first, it does
// not. The unsanitized render is asserted too, so the test fails if the leak
// ever stops being real and the scrub becomes dead weight.
func TestSanitizeKeepsCredentialsOutOfRenderedChannels(t *testing.T) {
	const (
		bearer  = "Bearer 9f2a7c4e1b8d3a6f5e0c9b2a7d4e1f8a"
		cookie  = "session=8f2a7c4e1b8d3a6f5e0c9b2a7d4e1f8a"
		openAI  = "sk-proj-9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdef"
		summary = "login response: Authorization: " + bearer + "; Set-Cookie: " + cookie + "; key " + openAI
	)
	msg := Message{Items: []Item{{
		FindingID: 7,
		Name:      "Credential echoed at /api/login (" + openAI + ")",
		VulnClass: "info_disclosure",
		Severity:  "high",
		Summary:   summary,
		Assets:    []string{"https://user:pw@example.test/"},
	}}}

	unsanitizedMD, _ := markdownBody(msg, 0)
	unsanitizedHTML := htmlBody(msg, 0)
	for _, leaked := range []string{"9f2a7c4e1b8d3a6f5e0c9b2a7d4e1f8a", openAI} {
		if !strings.Contains(unsanitizedMD, leaked) || !strings.Contains(unsanitizedHTML, leaked) {
			t.Fatalf("the raw message no longer leaks %q; the scrub below is not covering a real leak", leaked)
		}
	}

	clean := Sanitize(msg)
	cleanMD, _ := markdownBody(clean, 0)
	for name, out := range map[string]string{
		"markdown": cleanMD,
		"html":     htmlBody(clean, 0),
	} {
		for _, leaked := range []string{"9f2a7c4e1b8d3a6f5e0c9b2a7d4e1f8a", openAI, "8f2a7c4e1b8d3a6f5e0c9b2a7d4e1f8a", "user:pw@"} {
			if strings.Contains(out, leaked) {
				t.Fatalf("%s render still carries %q:\n%s", name, leaked, out)
			}
		}
		if !strings.Contains(out, "REDACTED") {
			t.Fatalf("%s render carries no redaction marker:\n%s", name, out)
		}
	}
}

// The scrub must not touch the parts of a message that carry no target text.
func TestSanitizeKeepsTheMessageShape(t *testing.T) {
	msg := Message{Items: []Item{{
		FindingID: 11,
		Name:      "Reflected XSS in search",
		VulnClass: "xss",
		Severity:  "medium",
		Summary:   "the q parameter is echoed unescaped",
		Assets:    []string{"example.test"},
		DetailURL: "https://artex.example/findings/11",
	}}, Batch: true, WindowMinutes: 30}
	out := Sanitize(msg)
	if out.Items[0].Name != msg.Items[0].Name || out.Items[0].Summary != msg.Items[0].Summary ||
		out.Items[0].Assets[0] != "example.test" || out.Items[0].FindingID != 11 ||
		out.Items[0].DetailURL != msg.Items[0].DetailURL || !out.Batch || out.WindowMinutes != 30 {
		t.Fatalf("sanitize rewrote a credential-free message: %+v", out)
	}
	if len(msg.Items) != 1 || msg.Items[0].Summary != "the q parameter is echoed unescaped" {
		t.Fatalf("sanitize mutated its input: %+v", msg)
	}
}
