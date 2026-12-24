package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A Claude Code CLI profile is usable without a key wherever a profile can be
// used: saved over the API, loaded, in a task chain and the pool, and tested.
func TestClaudeCLIProfileLifecycle(t *testing.T) {
	skipWithoutDSN(t)
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	bin := t.TempDir()
	script := `#!/bin/sh
echo '{"type":"stream_event","event":{"type":"message_start","message":{"usage":{"input_tokens":1}}}}'
echo '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"OK"}}}'
echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}}'
echo '{"type":"stream_event","event":{"type":"message_stop"}}'
`
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	post := func(h http.HandlerFunc, body map[string]any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	profile := func(edit map[string]any) map[string]any {
		p := map[string]any{"name": "t-claude-cli", "format": "claude-code-cli", "model": "sonnet", "base_url": "https://ignored.example", "api_key": "ignored"}
		for k, v := range edit {
			p[k] = v
		}
		return p
	}
	if code, out := post(s.pgSaveProfile, profile(map[string]any{"proxy": "http://8.8.8.8:8080"})); code != 400 {
		t.Fatalf("a proxy must be refused: %d %v", code, out)
	}
	code, out := post(s.pgSaveProfile, profile(nil))
	if code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	pid := int64(out["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pid) })

	stored, err := m.pg.ProfileByID(pid)
	if err != nil || stored == nil || stored.APIKey != "" || stored.BaseURL != "" {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	if err := s.validateTaskProfileIDs([]int64{pid}); err != nil {
		t.Fatal(err)
	}
	if r := s.resolutionFromProfile(stored, "test"); !r.Available {
		t.Fatalf("resolution = %+v", r)
	}
	pool, err := m.pg.PoolProfiles()
	if err != nil || !slices.ContainsFunc(pool, func(p *db.LLMProfile) bool { return p.ID == pid }) {
		t.Fatalf("not in the failover pool (%v)", err)
	}
	if _, out := post(s.testLLM, map[string]any{"profile_id": pid, "provider": "claude-code-cli", "model": "sonnet"}); out["ok"] != true || out["reply"] != "OK" {
		t.Fatalf("connection test: %v", out)
	}
	if _, out := post(s.pgListModels, map[string]any{"provider": "claude-code-cli"}); out["ok"] != true || len(out["models"].([]any)) == 0 {
		t.Fatalf("models: %v", out)
	}

	// A draft switched from a proxied keyless profile must not test with that proxy.
	proxied, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-claude-cli-proxied", Format: "ollama", Model: "m", Proxy: "http://8.8.8.8:8080", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", proxied) })
	if _, out := post(s.testLLM, map[string]any{"profile_id": proxied, "provider": " claude-code-cli ", "model": "sonnet", "proxy": ""}); out["ok"] != true {
		t.Fatalf("connection test of a converted profile: %v", out)
	}

	// Converting a profile must not drop its saved key.
	keyed, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-claude-cli-keyed", Format: "anthropic", Model: "m", APIKey: "synthetic-key"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", keyed) })
	if code, out := post(s.pgSaveProfile, profile(map[string]any{"id": keyed, "name": "t-claude-cli-keyed"})); code != 400 {
		t.Fatalf("converting a keyed profile: %d %v", code, out)
	}
	if p, _ := m.pg.ProfileByID(keyed); p == nil || p.APIKey != "synthetic-key" {
		t.Fatal("the saved key is gone")
	}
}
