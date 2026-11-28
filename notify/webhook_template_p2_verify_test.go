package notify

import (
	"encoding/json"
	"strings"
	"testing"
)

// P2 verification (28/11): the 22wager notification on 27/11 03:01Z failed with
// "body template did not render valid JSON" because the Slack template interpolated
// .Title/.Name/.Summary RAW — one quote/backslash/newline from a finding broke the
// whole body and the Slack channel fell out of service. The fix wraps every string
// field in {{jsone ...}} (one level of JSON string escaping; output round-trips
// byte-for-byte). This test pins: OLD raw template breaks on hostile data (RED),
// NEW jsone template renders valid JSON with no visible escape artifacts (GREEN).

const slackP2OldTemplate = `{"text": ":rotating_light: ARTEX *{{.Title}}* ({{.Count}} item(s))\n{{range .Items}}{{if .StatusLabel}}[status] {{.StatusLabel}} - {{.Name}} ({{.VulnClass}}){{else}}[{{.SeverityLabel}}] {{.Name}} - {{.VulnClass}}{{end}}: {{.Summary}}{{if .DetailURL}}\n<{{.DetailURL}}|open>{{end}}\n{{end}}"}`

const slackP2NewTemplate = `{"text": ":rotating_light: ARTEX *{{jsone .Title}}* ({{.Count}} item(s))\n{{range .Items}}{{if .StatusLabel}}[status] {{jsone .StatusLabel}} - {{jsone .Name}} ({{jsone .VulnClass}}){{else}}[{{jsone .SeverityLabel}}] {{jsone .Name}} - {{jsone .VulnClass}}{{end}}: {{jsone .Summary}}{{if .DetailURL}}\n<{{jsone .DetailURL}}|open>{{end}}\n{{end}}"}`

func nastyP2Message() Message {
	return Message{
		HomeURL: "http://127.0.0.1:8787",
		Items: []Item{{
			FindingID:  1,
			Name:       `IDOR on "wallet" \deposits`,
			VulnClass:  "BOLA",
			Severity:   "high",
			Summary:    "Unauth read of balance: \"amount\": 999\nvia /api/v1/wallet/deposits",
			Assets:     []string{"bet065.bet"},
			DetailURL:  "http://127.0.0.1:8787/tasks/1/findings/1",
			FromStatus: "pending",
			ToStatus:   "confirmed",
		}},
	}
}

func TestSlackTemplateEscapingP2(t *testing.T) {
	msg := nastyP2Message()

	oldBody, err := renderWebhookBody(slackP2OldTemplate, msg)
	if err != nil {
		t.Fatalf("old template should still render (gate is post-render): %v", err)
	}
	if json.Valid([]byte(oldBody)) {
		t.Skipf("old template rendered valid JSON for this input (incident shape not reproduced):\n%s", oldBody)
	}
	t.Logf("RED confirmed: old raw template invalid JSON on hostile data")

	newBody, err := renderWebhookBody(slackP2NewTemplate, msg)
	if err != nil {
		t.Fatalf("new template render error: %v", err)
	}
	if !json.Valid([]byte(newBody)) {
		t.Fatalf("GREEN FAILED: new template rendered invalid JSON:\n%s", newBody)
	}

	var parsed struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(newBody), &parsed); err != nil {
		t.Fatalf("unmarshal rendered body: %v", err)
	}
	// Exact values must survive byte-for-byte: real quotes, single backslash,
	// real newline — and NO escape artifacts may be visible in the message.
	for _, want := range []string{
		`IDOR on "wallet" \deposits`,
		"Unauth read of balance: \"amount\": 999\nvia /api/v1/wallet/deposits",
		"[status] Pending",
		"<http://127.0.0.1:8787/tasks/1/findings/1|open>",
	} {
		if !strings.Contains(parsed.Text, want) {
			t.Fatalf("content not preserved verbatim, missing %q in:\n%s", want, parsed.Text)
		}
	}
	for _, artifact := range []string{`\\"`, `\\`, `\\n`} {
		if strings.Contains(parsed.Text, artifact) {
			t.Fatalf("escape artifact %q visible in rendered message:\n%s", artifact, parsed.Text)
		}
	}
	t.Logf("GREEN: valid JSON + byte-for-byte round-trip (%d chars)", len(parsed.Text))
}

// TestJsoneNonStringScalars guards the non-string branch: numbers/booleans must
// pass through unquoted so templates can still interpolate scalars into JSON
// numbers without forcing "1" (a string) into the output.
func TestJsoneNonStringScalars(t *testing.T) {
	body, err := renderWebhookBody(`{"n": {{jsone .Count}}, "q": "{{jsone .Title}}"}`, singleMsg())
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	var parsed struct {
		N   int    `json:"n"`
		Q   string `json:"q"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("invalid JSON body: %v\n%s", err, body)
	}
	if parsed.N != 1 {
		t.Fatalf("scalar Count not preserved as JSON number: %s", body)
	}
	if parsed.Q == "" {
		t.Fatalf("Title lost: %s", body)
	}
}
