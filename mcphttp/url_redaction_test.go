package mcphttp

import (
	"strings"
	"testing"
)

// A configured endpoint can carry credentials in userinfo or query; the
// validation error must not echo them into logs or API responses.
func TestParseMCPURLErrorDoesNotEchoCredentials(t *testing.T) {
	for _, raw := range []string{
		"ftp://user:secret-value@mcp.example.com/message?api_key=secret-value",
		"https://mcp.example.com/%zz?token=secret-value",
	} {
		_, err := parseMCPURL(raw)
		if err == nil {
			t.Fatalf("parseMCPURL(%q) succeeded, want a refusal", raw)
		}
		if strings.Contains(err.Error(), "secret-value") {
			t.Fatalf("error %q echoes the credential from %q", err, raw)
		}
	}
}
