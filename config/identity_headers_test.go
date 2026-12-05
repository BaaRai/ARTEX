package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Onda 4.1: per-engagement pinned headers in the task_user_agents schema.
// The identity becomes a full header SET (UA rules stay separate), so every
// stdlib-lane request of one target session carries the same declared face.

func writeIdentityConfig(t *testing.T, body string) Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("ARTEX_CONFIG", path)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cfg
}

func TestAssessmentIdentityHeadersRoundtrip(t *testing.T) {
	cfg := writeIdentityConfig(t, `{"task_user_agents":{
		"50":{"reference":"X9","origins":["https://shop.example.test"],
		     "headers":{"X-Engagement-Ref":"x9","Accept-Language":"pt-BR, en;q=0.9"}}
	}}`)
	id := cfg.TaskUserAgents["50"]
	got := id.Headers()
	if len(got) != 2 || got["X-Engagement-Ref"] != "x9" || got["Accept-Language"] != "pt-BR, en;q=0.9" {
		t.Fatalf("Headers() = %v, want the two pinned entries", got)
	}
	// Defensive copy: mutating the result never reaches the stored identity.
	got["X-Engagement-Ref"] = "tampered"
	if again := id.Headers(); again["X-Engagement-Ref"] != "x9" {
		t.Fatalf("Headers() must hand out copies, store shows %q", again["X-Engagement-Ref"])
	}
	if ua := id.UserAgent(); ua != "ARTEX-Assessment/1.0 (engagement=X9)" {
		t.Fatalf("UA rule regressed with headers present: %q", ua)
	}
}

func TestAssessmentIdentityHeadersValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"space in header name", `{"task_user_agents":{"51":{"origins":["https://s.test"],"headers":{"Bad Header":"v"}}}}`},
		{"control char in value", `{"task_user_agents":{"52":{"origins":["https://s.test"],"headers":{"X-C":"a\u0001b"}}}}`},
		{"empty name", `{"task_user_agents":{"53":{"origins":["https://s.test"],"headers":{"":"v"}}}}`},
		// Reviewer ruling 2: two names differing only in case canonicalize to
		// the same wire header; map iteration would pick a winner per request
		// and break the byte-identical-session AC. Reject the collision.
		{"case-colliding names", `{"task_user_agents":{"54":{"origins":["https://s.test"],"headers":{"x-ref":"a","X-REF":"b"}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			t.Setenv("ARTEX_CONFIG", path)
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load()
			if err == nil {
				t.Fatalf("expected a load error for %s, got none", tc.name)
			}
		})
	}
}
