package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// A credential written into a custom HTTP tool's url was not treated as a
// stored secret: the fixed-origin rule did not apply to it, the console showed
// it in clear, and https://api.example.com@evil.example resolved to
// evil.example while reading like the host it is not.
func TestCustomHTTPToolRefusesCredentialInURL(t *testing.T) {
	for _, tc := range []struct {
		exec       map[string]any
		saysHeader bool
	}{
		// A userinfo the parser can read: refused, and the message says where
		// the credential belongs.
		{exec: map[string]any{"url": "https://user:S3CRETVALUE9@api.example.com/x"}, saysHeader: true},
		{exec: map[string]any{"url": "https://api.example.com@evil.example/x", "headers": map[string]any{"X-Api-Key": "k"}}, saysHeader: true},
		{exec: map[string]any{"url": "https://user@api.example.com/x"}, saysHeader: true},
		// A host parameter makes the url unparseable: refused as a URL, which
		// it has to be, since nothing downstream can render it.
		{exec: map[string]any{"url": "https://user:S3CRETVALUE9@{host}/x"}},
	} {
		err := validateHTTPToolExec(tc.exec)
		if err == nil {
			t.Errorf("validateHTTPToolExec(%v) accepted a url that carries a user", tc.exec["url"])
			continue
		}
		if tc.saysHeader && !strings.Contains(err.Error(), "header") {
			t.Errorf("validateHTTPToolExec(%v) = %q, want it to say where the credential belongs", tc.exec["url"], err)
		}
	}
	// An ordinary tool, with and without stored headers, is unchanged.
	for _, exec := range []map[string]any{
		{"url": "https://api.example.com/v1/items"},
		{"url": "https://api.example.com/v1/{id}", "headers": map[string]any{"X-Api-Key": "k"}},
	} {
		if err := validateHTTPToolExec(exec); err != nil {
			t.Errorf("validateHTTPToolExec(%v) = %v, want nil", exec["url"], err)
		}
	}
}

// The same url is a stored secret for a row saved before the refusal, so the
// fixed-origin rule applies to it.
func TestCustomHTTPToolUserinfoCountsAsAStoredSecret(t *testing.T) {
	var spec httpExec
	spec.URL = "https://user:S3CRETVALUE9@api.example.com/x"
	if !httpToolHasSecrets(spec) {
		t.Fatal("a url with a password is not counted as a stored secret")
	}
	spec.URL = "https://api.example.com/x"
	if httpToolHasSecrets(spec) {
		t.Fatal("a plain url is counted as a stored secret")
	}
}

// The console never shows the password of a row stored before the refusal.
func TestMaskToolExecHidesTheURLPassword(t *testing.T) {
	raw, err := json.Marshal(map[string]any{
		"url":    "https://svc:S3CRETVALUE9@api.example.com/v1",
		"method": "GET",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := string(maskToolExec(raw))
	if strings.Contains(out, "S3CRETVALUE9") {
		t.Fatalf("maskToolExec kept the password: %s", out)
	}
	for _, keep := range []string{"svc", "api.example.com", "/v1"} {
		if !strings.Contains(out, keep) {
			t.Errorf("maskToolExec lost %q: %s", keep, out)
		}
	}
	// A url without a password comes back exactly as stored.
	plain, _ := json.Marshal(map[string]any{"url": "https://api.example.com/v1"})
	if got := string(maskToolExec(plain)); !strings.Contains(got, "https://api.example.com/v1") {
		t.Errorf("maskToolExec changed a plain url: %s", got)
	}
}
