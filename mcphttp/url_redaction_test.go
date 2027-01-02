package mcphttp

import (
	"bufio"
	"context"
	"net/http"
	"net/url"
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

// url.Parse accepts an out-of-range numeric port; it must be refused inside
// parseMCPURL, before either transport can echo the full configured URL
// (query token included) in a downstream dial/request error.
func TestOutOfRangePortRefusedWithoutEchoingURL(t *testing.T) {
	for _, raw := range []string{
		"https://mcp.example.com:0/message?token=secret-value",
		"https://mcp.example.com:65536/message?token=secret-value",
		"https://mcp.example.com:99999/message?token=secret-value",
	} {
		if _, err := parseMCPURL(raw); err == nil {
			t.Fatalf("parseMCPURL(%q) succeeded, want a refusal", raw)
		} else if strings.Contains(err.Error(), "secret-value") {
			t.Fatalf("parseMCPURL error %q echoes the credential from %q", err, raw)
		}
		// Both transports validate through parseMCPURL first, so neither
		// reaches a downstream error that would quote the URL.
		if _, err := New(context.Background(), "test", raw, nil, false, 1); err == nil ||
			strings.Contains(err.Error(), "secret-value") {
			t.Fatalf("New(%q) error = %v, want a refusal without the credential", raw, err)
		}
		if _, err := NewSSE(context.Background(), "test", raw, nil, false); err == nil ||
			strings.Contains(err.Error(), "secret-value") {
			t.Fatalf("NewSSE(%q) error = %v, want a refusal without the credential", raw, err)
		}
	}
	for _, raw := range []string{
		"https://mcp.example.com/message",
		"https://mcp.example.com:1/message",
		"https://mcp.example.com:65535/message",
	} {
		if _, err := parseMCPURL(raw); err != nil {
			t.Fatalf("parseMCPURL(%q) = %v, want success", raw, err)
		}
	}
}

// The SSE cross-origin rejection must not echo the advertised endpoint: it
// can carry a session token in its query.
func TestSSECrossOriginErrorDoesNotEchoEndpoint(t *testing.T) {
	base, err := url.Parse("https://mcp.example.com/sse")
	if err != nil {
		t.Fatal(err)
	}
	stream := "data: https://other.example.com/message?session=secret-value\n\n"
	_, err = readSSEEndpoint(bufio.NewReader(strings.NewReader(stream)), base)
	if err == nil {
		t.Fatal("readSSEEndpoint accepted a cross-origin endpoint")
	}
	if strings.Contains(err.Error(), "secret-value") || strings.Contains(err.Error(), "other.example.com") {
		t.Fatalf("error %q echoes the advertised endpoint", err)
	}
}

// The cross-origin redirect refusal must not echo the target: Redacted()
// strips only the password, so a query token would still leak.
func TestRedirectRefusalDoesNotEchoTarget(t *testing.T) {
	base, err := url.Parse("https://mcp.example.com/message")
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse("https://other.example.com/message?session=secret-value")
	if err != nil {
		t.Fatal(err)
	}
	err = redirectPolicy(base)(&http.Request{URL: target}, nil)
	if err == nil {
		t.Fatal("redirectPolicy accepted a cross-origin redirect")
	}
	if strings.Contains(err.Error(), "secret-value") || strings.Contains(err.Error(), "other.example.com") {
		t.Fatalf("error %q echoes the redirect target", err)
	}
}
