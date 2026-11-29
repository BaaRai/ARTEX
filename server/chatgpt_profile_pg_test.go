package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/chatgptauth"
	"github.com/Autumn-27/artex/db"
)

func TestChatGPTProfileConversionKeepsExistingKey(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	const key = "synthetic-key"
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "conversion-test", Format: "openai", Model: "test", APIKey: key, Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	body, _ := json.Marshal(map[string]any{"id": id, "name": "conversion-test", "format": "chatgpt-plan", "model": "test"})
	rec := httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("conversion status = %d", rec.Code)
	}
	stored, err := m.pg.ProfileByID(id)
	if err != nil || stored == nil || stored.Format != "openai" || stored.APIKey != key {
		t.Fatal("rejected conversion changed the saved profile or key")
	}
}

func TestChatGPTSavedProfileLoadsProvider(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	expires := time.Now().Add(time.Hour)
	a, err := m.pg.SaveChatGPTRegistration(ctx, db.ChatGPTAccount{ClientID: "fake-client", Subject: "fake-subject", Label: "fixture"}, db.ChatGPTTokens{AccessToken: "fake-access", RefreshToken: "fake-refresh", IDToken: "fake-id", Scope: chatgptauth.DirectScope, TokenType: "Bearer", ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM chatgpt_accounts WHERE id=$1`, a.ID) })
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "chatgpt-profile-test", Format: "chatgpt-plan", Model: "fake-model", ChatGPTAccountID: &a.ID, Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	cfg, ok := s.loadProfileConfig(id)
	if !ok || cfg.Format != agent.FormatChatGPTPlan || cfg.ChatGPTAccountID != a.ID {
		t.Fatal("saved ChatGPT profile did not resolve to the authorized account")
	}
	if prov, _, ok := s.providerForProfile(id); !ok || prov == nil {
		t.Fatal("saved ChatGPT profile did not build a provider")
	}
}
