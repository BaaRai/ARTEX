package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// The MCP list response masks every header value, so the editor needs the
// scheme and header name from non-secret metadata: this derives them without
// ever returning the credential.
func TestMCPAuthHint(t *testing.T) {
	cases := []struct {
		env    string
		scheme string
		header string
	}{
		{`{"Authorization":"Bearer abc"}`, "bearer", "Authorization"},
		{`{"authorization":"bearer abc"}`, "bearer", "authorization"},
		{`{"X-API-Key":"k"}`, "apikey", "X-API-Key"},
		{`{"api_key":"k"}`, "apikey", "api_key"},
		{`{"X-Auth-Token":"t"}`, "apikey", "X-Auth-Token"},
		{`{"X-Secret":"s"}`, "apikey", "X-Secret"},
		{`{"Authorization":"Basic abc"}`, "", ""},
		{`{"Other":"v"}`, "", ""},
		{`not json`, "", ""},
	}
	for _, c := range cases {
		scheme, header := mcpAuthHint(json.RawMessage(c.env))
		if scheme != c.scheme || header != c.header {
			t.Errorf("mcpAuthHint(%s) = %q, %q; want %q, %q", c.env, scheme, header, c.scheme, c.header)
		}
	}
}

// The metadata must survive masking while the value itself is gone.
func TestMCPAuthHintOnlyExposesMetadata(t *testing.T) {
	const secret = "sk-super-secret-value"
	env := json.RawMessage(`{"Authorization":"Bearer ` + secret + `"}`)
	masked := string(maskMCPEnv(env))
	if masked == "" || strings.Contains(masked, secret) {
		t.Fatalf("masked env leaks the secret: %s", masked)
	}
	if scheme, header := mcpAuthHint(env); scheme != "bearer" || header != "Authorization" {
		t.Fatalf("hint = %q, %q; want bearer, Authorization", scheme, header)
	}
}
