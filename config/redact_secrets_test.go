package config

import (
	"strings"
	"testing"
)

func TestRedactSecretsBareShapes(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"key is nvapi-AbCdEfGh12345678 ok", "key is [redacted] ok"},
		{"token sk-aBcDeFgHiJkLmNoP1234 end", "token [redacted] end"},
		{"Authorization: Bearer abcdefgh12345678", "Authorization: Bearer [redacted]"},
		{"api_key=hunter2secret-value next", "api_key=[redacted] next"},
		{"x-api-key: abcdefghijklmnop", "x-api-key: [redacted]"},
		{"api_key=**** already masked", "api_key=**** already masked"},
		{"nothing to hide here", "nothing to hide here"},
		{"ghp_1234567890abcdefghijkl", "[redacted]"},
	}
	for _, tc := range cases {
		if got := RedactSecrets(tc.in); got != tc.want {
			t.Errorf("RedactSecrets(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// Exact values are scrubbed even when the shape is unknown.
	if got := RedactSecrets("leaked XYZZY-1 verbatim", "XYZZY-1"); got != "leaked [redacted] verbatim" {
		t.Errorf("exact scrub = %q", got)
	}
	if got := RedactSecrets("Bearer abc", ""); !strings.Contains(got, "Bearer abc") {
		t.Errorf("short bearer below shape threshold should pass through, got %q", got)
	}
}

func TestRedactAppliesBareShapes(t *testing.T) {
	got := Redact("postgres://u:p@h/db?api_key=nvapi-AbCdEfGh12345678")
	if strings.Contains(got, "nvapi-") {
		t.Fatalf("Redact left a bare NVIDIA key visible: %q", got)
	}
}
