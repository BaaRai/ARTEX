package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestOpenCodeConsoleBaseURL(t *testing.T) {
	tests := []struct {
		plan    string
		baseURL string
		kind    string
		wantErr bool
	}{
		{"", "https://opencode.ai/inference/openai/v1", "payg", false},
		{"payg", "https://opencode.ai/inference/openai/v1", "payg", false},
		{"zen", "https://opencode.ai/inference/openai/v1", "payg", false},
		{" GO ", "https://opencode.ai/inference/go/openai/v1", "go", false},
		{"unknown", "", "", true},
	}
	for _, tc := range tests {
		baseURL, kind, err := openCodeConsoleBaseURL(tc.plan)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("plan %q: expected error", tc.plan)
			}
			continue
		}
		if err != nil {
			t.Fatalf("plan %q: unexpected error: %v", tc.plan, err)
		}
		if baseURL != tc.baseURL || kind != tc.kind {
			t.Fatalf("plan %q: got (%q, %q), want (%q, %q)", tc.plan, baseURL, kind, tc.baseURL, tc.kind)
		}
	}
}

func TestOpenCodeConsoleSettingsFromEnv(t *testing.T) {
	t.Setenv("ARTEX_OPENCODE_CONSOLE_API_KEY", "oc_sk_test")
	t.Setenv("ARTEX_OPENCODE_CONSOLE_PLAN", "go")
	t.Setenv("ARTEX_OPENCODE_CONSOLE_MODEL", "")
	s, ok := openCodeConsoleSettingsFromEnv()
	if !ok {
		t.Fatal("expected settings to be enabled")
	}
	if s.APIKey != "oc_sk_test" || s.Plan != "go" || s.Model != "gpt-6-luna" {
		t.Fatalf("unexpected settings: %+v", s)
	}
	t.Setenv("ARTEX_OPENCODE_CONSOLE_API_KEY", "")
	if _, ok := openCodeConsoleSettingsFromEnv(); ok {
		t.Fatal("expected settings to be disabled without an API key")
	}
}

func TestSameOpenCodeConsoleProfile(t *testing.T) {
	a := &db.LLMProfile{
		Name:             openCodeConsoleProfileName,
		Format:           "openai",
		BaseURL:          "https://opencode.ai/inference/openai/v1",
		Model:            "gpt-6-luna",
		APIKey:           "oc_sk_test",
		UserAgent:        "artex/1.0",
		SessionHeaderKey: "x-opencode-session",
		Streaming:        true,
	}
	b := *a
	if !sameOpenCodeConsoleProfile(a, &b) {
		t.Fatal("identical profiles must compare equal")
	}
	b.APIKey = "oc_sk_changed"
	if sameOpenCodeConsoleProfile(a, &b) {
		t.Fatal("API key change must be detected")
	}
}
