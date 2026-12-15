package redact

import (
	"strings"
	"testing"
)

func TestStringRedactsSecrets(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"aws key", "key=AKIAIOSFODNN7EXAMPLE end"},
		{"github token", "token ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
		{"openai key", "sk-abcdefghijklmnopqrstuvwxyz0123"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36"},
		{"bearer", "Authorization: Bearer abcDEF123456.tokenvalue"},
		{"password json", `{"password":"hunter2","user":"bob"}`},
		{"api_key form", "x-api-key=supersecretvalue123&foo=bar"},
		{"url creds", "https://admin:s3cr3tP@ss@example.com/path"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"},
	}
	secrets := []string{
		"AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"sk-abcdefghijklmnopqrstuvwxyz0123", "SflKxwRJSMeKKF2QT4fwpMeJf36",
		"abcDEF123456.tokenvalue", "hunter2", "supersecretvalue123", "s3cr3tP@ss", "MIIabc",
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := String(c.in)
			if !strings.Contains(out, Placeholder) {
				t.Fatalf("expected a redaction in %q -> %q", c.in, out)
			}
			for _, s := range secrets {
				if strings.Contains(c.in, s) && strings.Contains(out, s) {
					t.Fatalf("secret %q leaked through: %q", s, out)
				}
			}
		})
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
