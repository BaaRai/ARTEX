package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func serverTestChatGPTJWT(t *testing.T, accountID, email string) string {
	t.Helper()
	claims := map[string]any{
		"email": email,
		"exp":   time.Now().Add(time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": accountID,
			"chatgpt_plan_type":  "plus",
		},
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func writeServerChatGPTAuth(t *testing.T, path string) {
	t.Helper()
	token := serverTestChatGPTJWT(t, "acct-test", "user@example.test")
	raw, _ := json.Marshal(map[string]any{
		"auth_mode": "chatgpt",
		"tokens": map[string]any{
			"id_token":      token,
			"access_token":  "access-test",
			"refresh_token": "refresh-test",
			"account_id":    "acct-test",
		},
		"last_refresh": time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestConfigFromProfileChatGPTRequiresSharedLogin(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv(agent.ChatGPTAuthFileEnv, authFile)

	p := &db.LLMProfile{Name: "chatgpt", Format: "chatgpt", Model: "", BaseURL: "", Streaming: false}
	if _, ok := configFromProfile(p); ok {
		t.Fatal("configFromProfile ok=true without a ChatGPT login")
	}
	writeServerChatGPTAuth(t, authFile)
	cfg, ok := configFromProfile(p)
	if !ok {
		t.Fatal("configFromProfile ok=false with a ChatGPT login")
	}
	if cfg.Format != agent.FormatChatGPT || cfg.BaseURL != agent.DefaultChatGPTBaseURL || cfg.Model == "" || !cfg.Stream || cfg.NeedsAPIKey() {
		t.Fatalf("config=%+v", cfg)
	}
	if cfg.Provider() != "chatgpt" {
		t.Fatalf("Provider()=%q", cfg.Provider())
	}
}

func TestChatGPTTestEndpointRequiresLoginAndOfficialBase(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv(agent.ChatGPTAuthFileEnv, authFile)
	s := &Server{allowLoopbackModels: true}

	resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "chatgpt", "model": "gpt-6.2-sol", "base_url": "", "api_key": "", "streaming": false,
	})
	if resp["ok"] != false || !strings.Contains(resp["error"].(string), "not signed in") {
		t.Fatalf("unsigned test resp=%v", resp)
	}

	writeServerChatGPTAuth(t, authFile)
	resp = postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "chatgpt", "model": "gpt-6.2-sol", "base_url": "https://evil.example/v1", "api_key": "", "streaming": false,
	})
	if resp["ok"] != false || !strings.Contains(resp["error"].(string), agent.DefaultChatGPTBaseURL) {
		t.Fatalf("custom base test resp=%v", resp)
	}
}

func TestCheckModelRouteChatGPT(t *testing.T) {
	s := &Server{}
	if err := s.checkModelRoute(context.Background(), agent.ConfigFrom("chatgpt", "gpt-6.2-sol", "", "", "")); err != nil {
		t.Fatalf("official ChatGPT route rejected: %v", err)
	}
	if err := s.checkModelRoute(context.Background(), agent.ConfigFrom("chatgpt", "gpt-6.2-sol", "https://evil.example/v1", "", "")); err == nil {
		t.Fatal("custom ChatGPT base was accepted")
	}
}

func TestChatGPTLoginHandlers(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv(agent.ChatGPTAuthFileEnv, authFile)
	idTok := serverTestChatGPTJWT(t, "acct-test", "user@example.test")
	var tokenPolls atomic.Int32
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/accounts/deviceauth/usercode":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"device_auth_id":"dev-1","user_code":"ABCD-1234","interval":"1"}`))
		case "/api/accounts/deviceauth/token":
			if tokenPolls.Add(1) == 1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"authorization_code":"code-1","code_challenge":"c","code_verifier":"v"}`))
		case "/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"id_token":      idTok,
				"access_token":  "access-login",
				"refresh_token": "refresh-login",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer authSrv.Close()

	s := &Server{chatGPTAuthBase: authSrv.URL}
	// Status before sign-in.
	rec := httptest.NewRecorder()
	s.chatGPTAuthStatus(rec, httptest.NewRequest(http.MethodGet, "/api/llm/chatgpt/status", nil))
	var status agent.ChatGPTAuthStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || status.LoggedIn {
		t.Fatalf("initial status=%s err=%v", rec.Body.String(), err)
	}

	// Start device sign-in.
	rec = httptest.NewRecorder()
	s.chatGPTLoginStart(rec, httptest.NewRequest(http.MethodPost, "/api/llm/chatgpt/login/start", bytes.NewReader(nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("start status=%d body=%s", rec.Code, rec.Body.String())
	}
	var start struct {
		LoginID         string `json:"login_id"`
		VerificationURL string `json:"verification_url"`
		UserCode        string `json:"user_code"`
		IntervalSeconds int    `json:"interval_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	if start.LoginID == "" || start.UserCode != "ABCD-1234" || start.VerificationURL != authSrv.URL+"/codex/device" || start.IntervalSeconds != 1 {
		t.Fatalf("start=%+v", start)
	}

	poll := func() map[string]any {
		req := httptest.NewRequest(http.MethodGet, "/api/llm/chatgpt/login/"+start.LoginID, nil)
		req.SetPathValue("id", start.LoginID)
		rec := httptest.NewRecorder()
		s.chatGPTLoginPoll(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	if out := poll(); out["status"] != "pending" {
		t.Fatalf("first poll=%v", out)
	}
	time.Sleep(1100 * time.Millisecond)
	out := poll()
	if out["status"] != "complete" {
		t.Fatalf("second poll=%v", out)
	}
	auth, _ := out["auth"].(map[string]any)
	if auth["logged_in"] != true || auth["email"] != "user@example.test" {
		t.Fatalf("complete auth=%v", auth)
	}
	if _, err := os.Stat(authFile); err != nil {
		t.Fatalf("shared auth file not written: %v", err)
	}
}
