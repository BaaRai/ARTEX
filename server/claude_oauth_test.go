package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const claudeTestToken = "sk-ant-oat01-SERVER-PROFILE-TESTONLY"

// A claude-oauth profile keeps its setup-token sealed and write-only, drops it
// when asked, never sends it over another proxy, and stays resolvable for
// tasks without one. Nothing here starts the sidecar: building the provider is
// lazy.
func TestClaudeOAuthProfileToken(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-claude-oauth-server", Format: "anthropic", Model: "claude-test", APIKey: "synthetic-anthropic-key", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	save := func(fields map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		fields["id"], fields["name"], fields["format"] = id, "t-claude-oauth-server", "claude-oauth"
		if _, ok := fields["model"]; !ok {
			fields["model"] = "sonnet"
		}
		body, _ := json.Marshal(fields)
		rec := httptest.NewRecorder()
		s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
		if strings.Contains(rec.Body.String(), "TESTONLY") {
			t.Fatal("a save response echoed the token")
		}
		return rec
	}
	load := func() *db.LLMProfile {
		t.Helper()
		p, err := m.pg.ProfileByID(id)
		if err != nil || p == nil {
			t.Fatalf("load: %v", err)
		}
		return p
	}
	if rec := save(map[string]any{"proxy": "socks5://127.0.0.1:1080"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("a socks5 proxy is not usable by the Claude CLI: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := save(map[string]any{"base_url": "https://typed.example", "api_key": ""}); rec.Code != http.StatusOK {
		t.Fatalf("switching to claude-oauth without a token: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if p := load(); p.Format != "claude-oauth" || p.APIKey != "" || p.BaseURL != "" {
		t.Fatal("the previous format's key or endpoint was kept")
	}
	if r := s.resolutionFromProfile(load(), "task_chain"); !r.Available {
		t.Fatalf("a claude-oauth profile without a token must be usable: %s", r.Reason)
	}

	if rec := save(map[string]any{"api_key": " " + claudeTestToken + " "}); rec.Code != http.StatusOK {
		t.Fatalf("save token: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if p := load(); p.APIKey != claudeTestToken || p.APIKeyHint != "" {
		t.Fatal("the token must load back as the profile's key")
	}
	var raw, hint string
	if err := m.pg.QueryRow(`SELECT COALESCE(api_key,''), COALESCE(api_key_hint,'') FROM llm_profiles WHERE id=$1`, id).Scan(&raw, &hint); err != nil {
		t.Fatal(err)
	}
	if raw == "" || strings.Contains(raw, "TESTONLY") || hint != "…ONLY" {
		t.Fatalf("token at rest: sealed=%v hint=%q", raw != "" && !strings.Contains(raw, "TESTONLY"), hint)
	}
	rec := httptest.NewRecorder()
	s.pgListProfiles(rec, httptest.NewRequest(http.MethodGet, "/api/llm/profiles", nil))
	if strings.Contains(rec.Body.String(), "TESTONLY") || !strings.Contains(rec.Body.String(), `"api_key_hint":"…ONLY"`) {
		t.Fatal("the profile list must show the hint only")
	}
	if rec := save(map[string]any{"model": "opus"}); rec.Code != http.StatusOK || load().APIKey != claudeTestToken {
		t.Fatalf("a blank token must keep the saved one: HTTP %d", rec.Code)
	}
	if rec := save(map[string]any{"proxy": "http://1.1.1.1:3128"}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "CLAUDE_CODE_OAUTH_TOKEN") {
		t.Fatalf("proxy change with a saved token: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := save(map[string]any{"proxy": "http://1.1.1.1:3128", "api_key": claudeTestToken + "2"}); rec.Code != http.StatusOK || load().APIKey != claudeTestToken+"2" || load().Proxy != "http://1.1.1.1:3128" {
		t.Fatalf("a new token with the new proxy: HTTP %d", rec.Code)
	}
	body, _ := json.Marshal(map[string]any{"id": id, "name": "t-claude-oauth-server", "format": "anthropic", "model": "claude-test", "proxy": "http://1.1.1.1:3128"})
	rec = httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("switching away with a blank key must ask for the API key: HTTP %d %s", rec.Code, rec.Body.String())
	}
	pool, err := m.pg.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range pool {
		found = found || p.ID == id
	}
	if !found {
		t.Fatal("a claude-oauth profile is a failover candidate")
	}
}

// The model list: Claude Code's list when the Models API gives none, the
// stored token only over its own proxy, and a 401 reported as such.
func TestClaudeOAuthModelList(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-claude-oauth-models", Format: "claude-oauth", Model: "sonnet", APIKey: claudeTestToken, Proxy: "http://1.1.1.1:3128", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	type ask struct{ token, proxy string }
	var asked []ask
	var fail error
	prev := claudeModelList
	claudeModelList = func(_ context.Context, token, proxy string) ([]agent.ClaudeModel, error) {
		asked = append(asked, ask{token, proxy})
		if fail != nil {
			return nil, fail
		}
		return []agent.ClaudeModel{{Value: "default", ResolvedModel: "claude-opus-5-5", DisplayName: "Default (recommended)", Description: "Opus 5.5"}, {Value: "sonnet", DisplayName: "Sonnet"}}, nil
	}
	t.Cleanup(func() { claudeModelList = prev })
	prevAPI := claudeAPIModelList
	claudeAPIModelList = func(context.Context, *http.Client, string) ([]agent.ClaudeModel, error) { return nil, nil }
	t.Cleanup(func() { claudeAPIModelList = prevAPI })

	list := func(fields map[string]any) map[string]any {
		t.Helper()
		fields["provider"] = "claude-oauth"
		body, _ := json.Marshal(fields)
		rec := httptest.NewRecorder()
		s.pgListModels(rec, httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader(body)))
		if rec.Code != 200 || strings.Contains(rec.Body.String(), "TESTONLY") {
			t.Fatalf("HTTP %d, or the token came back", rec.Code)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := list(map[string]any{"profile_id": id, "proxy": maskedSecret("http://1.1.1.1:3128")})
	if out["ok"] != true || len(asked) != 1 || asked[0] != (ask{claudeTestToken, "http://1.1.1.1:3128"}) {
		t.Fatalf("saved token: ok=%v asked=%d", out["ok"], len(asked))
	}
	if models, _ := out["models"].([]any); len(models) != 2 || models[0] != "default" {
		t.Fatalf("models %v", out["models"])
	}
	info, _ := out["model_info"].([]any)
	if len(info) != 2 {
		t.Fatalf("model_info %v", out["model_info"])
	}
	if first, _ := info[0].(map[string]any); first["display_name"] != "Default (recommended)" || first["resolved_model"] != "claude-opus-5-5" {
		t.Fatalf("model_info %v", out["model_info"])
	}
	if out := list(map[string]any{"profile_id": id, "proxy": maskedSecret("http://1.1.1.1:3128"), "api_key": "sk-ant-oat01-TYPED-TESTONLY"}); out["ok"] != true || asked[1].token != "sk-ant-oat01-TYPED-TESTONLY" {
		t.Fatalf("typed token: ok=%v", out["ok"])
	}
	if out := list(map[string]any{"profile_id": id, "proxy": "http://8.8.8.8:3128"}); out["ok"] != false || len(asked) != 2 || !strings.Contains(out["error"].(string), "only sent over the proxy") {
		t.Fatalf("changed proxy: %v asked=%d", out, len(asked))
	}
	if out := list(map[string]any{}); out["ok"] != false || out["error"] != agent.ClaudeTokenMessage || len(asked) != 2 {
		t.Fatalf("no token: %v asked=%d", out, len(asked))
	}
	fail = &agent.ClaudeAuthError{}
	if out := list(map[string]any{"api_key": "sk-ant-oat01-BAD-TESTONLY"}); out["ok"] != false || out["error"] != agent.ClaudeTokenMessage {
		t.Fatalf("rejected token: %v", out)
	}
	fail = errors.New("claude-oauth: Node.js not found (node); install Node 22")
	if out := list(map[string]any{"api_key": "sk-ant-oat01-NODE-TESTONLY"}); out["ok"] != false || !strings.Contains(out["error"].(string), "Node.js not found") {
		t.Fatalf("missing Node: %v", out)
	}
	body, _ := json.Marshal(map[string]any{"provider": "claude-oauth", "model": "sonnet", "profile_id": id, "proxy": "http://8.8.8.8:3128"})
	rec := httptest.NewRecorder()
	s.testLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(body)))
	if !strings.Contains(rec.Body.String(), `"ok":false`) || !strings.Contains(rec.Body.String(), "only sent over the proxy") || strings.Contains(rec.Body.String(), "TESTONLY") {
		t.Fatalf("test with another proxy: %s", rec.Body.String())
	}
}

// The picker shows the Models API list when it has one.
func TestClaudeOAuthModelListPrefersAPIModels(t *testing.T) {
	var sdkErr, apiErr error
	var apiModels []agent.ClaudeModel
	var apiTokens []string
	sdkCalls := 0
	prev, prevAPI := claudeModelList, claudeAPIModelList
	t.Cleanup(func() { claudeModelList, claudeAPIModelList = prev, prevAPI })
	claudeModelList = func(context.Context, string, string) ([]agent.ClaudeModel, error) {
		sdkCalls++
		if sdkErr != nil {
			return nil, sdkErr
		}
		return []agent.ClaudeModel{{Value: "default", DisplayName: "Default"}, {Value: "model-b", DisplayName: "B"}}, nil
	}
	claudeAPIModelList = func(_ context.Context, _ *http.Client, token string) ([]agent.ClaudeModel, error) {
		apiTokens = append(apiTokens, token)
		return apiModels, apiErr
	}
	s := &Server{}
	list := func() map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		s.listClaudeModels(rec, httptest.NewRequest(http.MethodPost, "/api/llm/models", nil), claudeTestToken, "", nil)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	apiModels = []agent.ClaudeModel{{Value: "model-a", DisplayName: "Model A"}, {Value: "model-b", DisplayName: "Model B"}}
	out := list()
	if want := []any{"model-a", "model-b"}; out["ok"] != true || !reflect.DeepEqual(out["models"], want) || sdkCalls != 0 || len(apiTokens) != 1 || apiTokens[0] != claudeTestToken {
		t.Fatalf("API list: %v sdk=%d tokens=%d", out, sdkCalls, len(apiTokens))
	}
	if info, _ := out["model_info"].([]any); len(info) != 2 || info[0].(map[string]any)["display_name"] != "Model A" {
		t.Fatalf("model_info %v", out["model_info"])
	}
	apiModels, apiErr = nil, errors.New("unavailable")
	if out := list(); out["ok"] != true || !reflect.DeepEqual(out["models"], []any{"default", "model-b"}) || sdkCalls != 1 {
		t.Fatalf("API failure: %v sdk=%d", out, sdkCalls)
	}
	apiErr = nil
	if out := list(); out["ok"] != true || !reflect.DeepEqual(out["models"], []any{"default", "model-b"}) || sdkCalls != 2 {
		t.Fatalf("empty API list: %v sdk=%d", out, sdkCalls)
	}
	apiErr = &agent.ClaudeAuthError{}
	if out := list(); out["ok"] != false || out["error"] != agent.ClaudeTokenMessage || sdkCalls != 2 {
		t.Fatalf("API auth failure: %v sdk=%d", out, sdkCalls)
	}
	apiErr, sdkErr = errors.New("unavailable"), &agent.ClaudeAuthError{}
	if out := list(); out["ok"] != false || out["error"] != agent.ClaudeTokenMessage || sdkCalls != 3 {
		t.Fatalf("Claude Code auth failure: %v sdk=%d", out, sdkCalls)
	}
}

// The Models API request goes through the profile's proxy with the OAuth headers.
func TestClaudeOAuthModelsAPIUsesProfileProxy(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Host)
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)
	var logs bytes.Buffer
	prevLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prevLog) })
	s := &Server{allowLoopbackModels: true, modelLookupIP: publicLookup}
	pu, _ := url.Parse(proxy.URL)
	if got, err := s.claudeAPIModels(t.Context(), claudeTestToken, proxy.URL, pu); got != nil || err == nil {
		t.Fatalf("got %v, %v", got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != "CONNECT api.anthropic.com:443" {
		t.Fatalf("proxy saw %v", seen)
	}
	if !strings.Contains(logs.String(), "Models API") || strings.Contains(logs.String(), "TESTONLY") {
		t.Fatalf("log: %s", logs.String())
	}
}
