package redact

import (
	"strings"
	"testing"
)

// TestStringRedactsSecrets checks the COMPLETE redacted output for each fixture.
// Comparing the whole string (not just "contains placeholder" / "absent secret")
// is what guarantees a secret's suffix cannot survive: e.g. the URL case proves
// the embedded "@ss@example.com" is consumed rather than leaked after the first
// '@'.
func TestStringRedactsSecrets(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"aws key", "key=AKIAIOSFODNN7EXAMPLE end", "key=[REDACTED] end"},
		{"github token", "token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "token [REDACTED]"},
		{"openai key", "sk-abcdefghijklmnopqrstuvwxyz0123", "[REDACTED]"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36", "[REDACTED]"},
		{"bearer", "Authorization: Bearer abcDEF123456.tokenvalue", "Authorization: [REDACTED]"},
		{"password json", `{"password":"hunter2","user":"bob"}`, `{"password":"[REDACTED]","user":"bob"}`},
		{"api_key form", "x-api-key=supersecretvalue123&foo=bar", "x-api-key=[REDACTED]&foo=bar"},
		// URL userinfo with an embedded '@' in the password: the whole "p@ss"
		// must be redacted through the LAST '@', with the suffix not leaking.
		{"url creds embedded at", "https://admin:p@ss@example.com/path", "https://admin:[REDACTED]@example.com/path"},
		// URL userinfo with no embedded '@' is still redacted.
		{"url creds plain", "ftp://user:simplepass@host.example.com/file", "ftp://user:[REDACTED]@host.example.com/file"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "[REDACTED]"},
		// Cookie header: EVERY name=value pair's value is redacted.
		{"cookie multi pair", "Cookie: session=abc123; theme=dark; token=xyz789", "Cookie: session=[REDACTED]; theme=[REDACTED]; token=[REDACTED]"},
		// Set-Cookie: only the cookie value is redacted; attributes stay intact.
		{"set-cookie attrs", "Set-Cookie: sessionid=secretvalue123; Path=/; HttpOnly; Secure; SameSite=Lax", "Set-Cookie: sessionid=[REDACTED]; Path=/; HttpOnly; Secure; SameSite=Lax"},
		// Quoted secret value with spaces and escaped quotes is fully redacted.
		{"quoted password spaces", `{"password":"my \"secret\" value"}`, `{"password":"[REDACTED]"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := String(c.in)
			if got != c.want {
				t.Fatalf("String(%q)\n got:  %q\n want: %q", c.in, got, c.want)
			}
			if !strings.Contains(got, Placeholder) {
				t.Fatalf("expected a redaction in %q -> %q", c.in, got)
			}
		})
	}
}

// TestStringNoSecretSuffixSurvives asserts that no fragment of a sensitive value
// survives, including the suffix after an embedded delimiter.
func TestStringNoSecretSuffixSurvives(t *testing.T) {
	leaks := map[string][]string{
		"https://admin:p@ss@example.com/path":              {"p@ss", "ss@example.com", "ss"},
		"Cookie: session=abc123; theme=dark; token=xyz789": {"abc123", "dark", "xyz789"},
		`{"password":"my \"secret\" value"}`:               {"my ", "secret", "value"},
	}
	for in, fragments := range leaks {
		out := String(in)
		for _, frag := range fragments {
			if strings.Contains(out, frag) {
				t.Fatalf("fragment %q leaked through: %q -> %q", frag, in, out)
			}
		}
	}
}

func TestStringPreservesBenignText(t *testing.T) {
	benign := []string{
		"The user clicked the password reset link.",
		"This endpoint returns a secret santa list.",
		"GET /api/tokens returned 200 OK",
		"nuclei found an exposed .git directory",
		"",
	}
	for _, b := range benign {
		if got := String(b); got != b {
			t.Errorf("benign text altered: %q -> %q", b, got)
		}
	}
}

func TestStringKeepsLabel(t *testing.T) {
	out := String(`{"password":"hunter2"}`)
	if !strings.Contains(out, "password") {
		t.Fatalf("label should be preserved: %q", out)
	}
	if strings.Contains(out, "hunter2") {
		t.Fatalf("value should be gone: %q", out)
	}
}

func TestBytes(t *testing.T) {
	out := Bytes([]byte("token ghp_abcdefghijklmnopqrstuvwxyz0123456789"))
	if strings.Contains(string(out), "ghp_abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Fatalf("secret leaked: %s", out)
	}
}
