package server

import (
	"strings"
	"testing"
)

func TestModelProviderPresets(t *testing.T) {
	ps := ModelProviderPresets()
	if len(ps) < 5 {
		t.Fatalf("expected the spec's provider presets, got %d", len(ps))
	}
	seen := map[string]bool{}
	wantKeys := map[string]bool{"deepseek": false, "glm": false, "kimi": false, "minimax": false, "qwen": false, "opencode": false}
	for _, p := range ps {
		if p.Key == "" || p.Name == "" || p.BaseURL == "" || p.DefaultModel == "" {
			t.Errorf("preset %q missing a required field", p.Key)
		}
		if p.Format != "openai" {
			t.Errorf("preset %q format=%q want openai", p.Key, p.Format)
		}
		if seen[p.Key] {
			t.Errorf("duplicate preset key %q", p.Key)
		}
		seen[p.Key] = true
		if !strings.HasPrefix(p.BaseURL, "http://") && !strings.HasPrefix(p.BaseURL, "https://") {
			t.Errorf("preset %q base url not a url: %q", p.Key, p.BaseURL)
		}
		if p.AuthType != "api_key" && p.AuthType != "local" {
			t.Errorf("preset %q bad auth type %q", p.Key, p.AuthType)
		}
		if _, ok := wantKeys[p.Key]; ok {
			wantKeys[p.Key] = true
		}
	}
	for k, ok := range wantKeys {
		if !ok {
			t.Errorf("missing expected provider preset %q", k)
		}
	}
}
