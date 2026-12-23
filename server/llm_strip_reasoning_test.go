package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// The save endpoint must accept ""/"on"/"off" (plus common synonyms, normalized),
// reject anything else with 400, and persist the normalized value.
func TestProfileStripReasoningContentValidation(t *testing.T) {
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true // test-only endpoint
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fake.Close)
	base := fake.URL + "/v1"

	for _, tc := range []struct {
		name       string
		in         any // nil = field omitted from the request body
		wantStored string
		wantStatus int
	}{
		{"omitted defaults to empty", nil, "", http.StatusOK},
		{"empty string", "", "", http.StatusOK},
		{"on", "on", "on", http.StatusOK},
		{"off", "off", "off", http.StatusOK},
		{"synonym true normalizes to on", "true", "on", http.StatusOK},
		{"synonym 0 normalizes to off", "0", "off", http.StatusOK},
		{"uppercase ON normalizes", "ON", "on", http.StatusOK},
		{"garbage rejected", "sometimes", "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := fmt.Sprintf("t-strip-reasoning-%d", time.Now().UnixNano())
			form := map[string]any{
				"name": name, "format": "openai", "model": "probe-model",
				"base_url": base, "api_key": "synthetic-key", "streaming": false,
			}
			if tc.in != nil {
				form["strip_reasoning_content"] = tc.in
			}
			rec := saveProfileRequest(s, form)
			if rec.Code != tc.wantStatus {
				t.Fatalf("save status=%d body=%s, want %d", rec.Code, rec.Body, tc.wantStatus)
			}
			if tc.wantStatus != http.StatusOK {
				return
			}
			var savedBody struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &savedBody); err != nil || savedBody.ID == 0 {
				t.Fatalf("save response has no id: %s (%v)", rec.Body, err)
			}
			saved, err := m.pg.ProfileByID(savedBody.ID)
			if err != nil || saved == nil {
				t.Fatalf("reload profile: %v", err)
			}
			t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, saved.ID) })
			if saved.StripReasoningContent != tc.wantStored {
				t.Fatalf("stored strip_reasoning_content=%q, want %q", saved.StripReasoningContent, tc.wantStored)
			}
		})
	}
}

// The stored value must reach the runtime agent.Config built from the profile.
func TestProfileStripReasoningContentReachesConfig(t *testing.T) {
	m, s := runtimeGuardServer(t)
	name := fmt.Sprintf("t-strip-reasoning-cfg-%d", time.Now().UnixNano())
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: name, Format: "openai", Model: "probe-model", APIKey: "synthetic-key",
		BaseURL: "https://api.mistral.ai/v1", StripReasoningContent: "on",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		t.Fatal("loadProfileConfig returned ok=false")
	}
	if cfg.StripReasoningContent != "on" {
		t.Fatalf("cfg.StripReasoningContent=%q, want \"on\"", cfg.StripReasoningContent)
	}
}

// The default keep policy ("", "off", ...) must hash exactly like a pre-upgrade
// profile so saved side-question snapshots stay usable; strip must invalidate them.
func TestSideModelIdentityStripReasoningCompat(t *testing.T) {
	cfg := agent.Config{Format: llm.FormatOpenAI, BaseURL: "https://api.example.test/v1", Model: "m", Stream: true}
	b, _ := json.Marshal([]any{cfg.Format, cfg.BaseURL, cfg.Model, cfg.ThinkingType, cfg.ReasoningEffort, cfg.Stream, cfg.MaxTokensField, cfg.ExtraBody, cfg.SessionHeaderKey, cfg.Options, cfg.UserAgent})
	h := sha256.Sum256(b)
	legacy := hex.EncodeToString(h[:])
	for _, v := range []string{"", "off", "no", "false"} {
		cfg.StripReasoningContent = v
		if got := sideModel(cfg, 1, "p").Identity; got != legacy {
			t.Fatalf("strip=%q identity changed: %s != legacy %s", v, got, legacy)
		}
	}
	for _, v := range []string{"on", "yes", "true", "1"} {
		cfg.StripReasoningContent = v
		if got := sideModel(cfg, 1, "p").Identity; got == legacy {
			t.Fatalf("strip=%q must invalidate the legacy identity", v)
		}
	}
}
