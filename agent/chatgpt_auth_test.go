package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func testChatGPTJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func testChatGPTTokens(t *testing.T, accessToken, refreshToken, accountID, email, plan string, exp time.Time) (string, string) {
	t.Helper()
	claims := map[string]any{
		"email": email,
		"exp":   exp.Unix(),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": accountID,
			"chatgpt_plan_type":  plan,
			"chatgpt_user_id":    "user-test",
		},
	}
	return testChatGPTJWT(t, claims), accessToken
}

func writeTestChatGPTAuth(t *testing.T, path, idToken, accessToken, refreshToken string) {
	t.Helper()
	doc := map[string]any{
		"auth_mode":      "chatgpt",
		"OPENAI_API_KEY": nil,
		"tokens": map[string]any{
			"id_token":       idToken,
			"access_token":   accessToken,
			"refresh_token":  refreshToken,
			"account_id":     "acct-test",
			"login_owner_id": "keep-me",
		},
		"last_refresh": time.Now().UTC().Format(time.RFC3339Nano),
		"extra_top":    "keep-top",
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestConfigFromChatGPT(t *testing.T) {
	c := ConfigFrom("chatgpt", "", "", "sk-ignored", "")
	if c.Format != FormatChatGPT {
		t.Fatalf("format=%v, want FormatChatGPT", c.Format)
	}
	if c.Provider() != "chatgpt" {
		t.Fatalf("Provider()=%q", c.Provider())
	}
	if c.BaseURL != DefaultChatGPTBaseURL {
		t.Fatalf("BaseURL=%q, want %q", c.BaseURL, DefaultChatGPTBaseURL)
	}
	if c.APIKey != "" {
		t.Fatalf("APIKey=%q, want empty", c.APIKey)
	}
	if c.Model != defaultOpenAIResponsesModel {
		t.Fatalf("Model=%q, want %q", c.Model, defaultOpenAIResponsesModel)
	}
	if !c.Stream || c.NeedsAPIKey() {
		t.Fatalf("Stream=%v NeedsAPIKey=%v", c.Stream, c.NeedsAPIKey())
	}
	if got := ConfigFrom("chatgpt", "gpt-6.3-astra", "https://chatgpt.com/backend-api/codex/responses/", "", "").BaseURL; got != DefaultChatGPTBaseURL {
		t.Fatalf("normalized BaseURL=%q", got)
	}

	for _, ok := range []string{
		"https://chatgpt.com/backend-api/codex",
		"https://chatgpt.com/backend-api/codex/",
		"https://gov.chatgpt.com/backend-api/codex",
		"https://chat.openai.com/backend-api/codex",
	} {
		if !IsChatGPTBaseURL(ok) {
			t.Errorf("IsChatGPTBaseURL(%q)=false", ok)
		}
	}
	for _, bad := range []string{
		"http://chatgpt.com/backend-api/codex",
		"https://evil.example/backend-api/codex",
		"https://chatgpt.com/backend-api/codex/responses",
		"https://chatgpt.com/backend-api/codex?x=1",
		"https://chatgpt.com:8443/backend-api/codex",
		"https://user@chatgpt.com/backend-api/codex",
	} {
		if IsChatGPTBaseURL(bad) {
			t.Errorf("IsChatGPTBaseURL(%q)=true", bad)
		}
	}
}

func TestFromEnvChatGPT(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv(ChatGPTAuthFileEnv, authFile)
	t.Setenv("ARTEX_LLM_PROVIDER", "chatgpt")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_LLM_PROXY", "")
	t.Setenv("OPENAI_API_KEY", "sk-unrelated")
	t.Setenv("ANTHROPIC_API_KEY", "")

	if _, ok := FromEnv(); ok {
		t.Fatal("FromEnv ok=true without a ChatGPT login")
	}
	idTok, accessTok := testChatGPTTokens(t, "access-old", "refresh-old", "acct-test", "user@example.test", "plus", time.Now().Add(time.Hour))
	writeTestChatGPTAuth(t, authFile, idTok, accessTok, "refresh-old")
	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv ok=false with a ChatGPT login")
	}
	if c.Format != FormatChatGPT || c.BaseURL != DefaultChatGPTBaseURL || c.Model != defaultOpenAIResponsesModel || c.APIKey != "" || !c.Stream {
		t.Fatalf("FromEnv config = %+v", c)
	}
}

func TestChatGPTProviderSendsSharedLoginAndResponsesBody(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv(ChatGPTAuthFileEnv, authFile)
	idTok, accessTok := testChatGPTTokens(t, "access-old", "refresh-old", "acct-test", "user@example.test", "plus", time.Now().Add(time.Hour))
	writeTestChatGPTAuth(t, authFile, idTok, accessTok, "refresh-old")

	var gotAuth, gotAccount, gotOriginator, gotBody atomic.Value
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		gotAccount.Store(r.Header.Get("chatgpt-account-id"))
		gotOriginator.Store(r.Header.Get("originator"))
		raw, _ := io.ReadAll(r.Body)
		gotBody.Store(string(raw))
		if r.Method != http.MethodPost || r.URL.Path != "/responses" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: response.output_text.delta\n"+
			`data: {"type":"response.output_text.delta","delta":"OK"}`+"\n\n"+
			"event: response.completed\n"+
			`data: {"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1}}}`+"\n\n")
	}))
	defer backend.Close()

	cfg := ConfigFrom("chatgpt", "gpt-6.2-sol", backend.URL, "", "")
	cfg.chatGPTAllowAnyBase = true
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var reply strings.Builder
	for ev, err := range prov.Stream(ctx, llm.CompletionRequest{
		System:   []string{"Reply OK"},
		Messages: []llm.Message{llm.UserText("ping")},
	}) {
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			reply.WriteString(ev.Text)
		}
	}
	if reply.String() != "OK" {
		t.Fatalf("reply=%q, want OK", reply.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("backend hits=%d, want 1", hits.Load())
	}
	if got := gotAuth.Load().(string); got != "Bearer access-old" {
		t.Fatalf("Authorization=%q", got)
	}
	if got := gotAccount.Load().(string); got != "acct-test" {
		t.Fatalf("chatgpt-account-id=%q", got)
	}
	if got := gotOriginator.Load().(string); got != chatGPTOriginator {
		t.Fatalf("originator=%q", got)
	}
	body := gotBody.Load().(string)
	if !strings.Contains(body, `"stream":true`) || !strings.Contains(body, `"store":false`) {
		t.Fatalf("Responses body missing streaming/stateless fields: %s", body)
	}
}

func TestChatGPTProviderRefreshesAfter401AndPersists(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv(ChatGPTAuthFileEnv, authFile)
	idTok, accessTok := testChatGPTTokens(t, "access-old", "refresh-old", "acct-test", "user@example.test", "plus", time.Now().Add(time.Hour))
	writeTestChatGPTAuth(t, authFile, idTok, accessTok, "refresh-old")

	newIDTok, _ := testChatGPTTokens(t, "access-new", "", "acct-test", "user@example.test", "plus", time.Now().Add(2*time.Hour))

	var refreshHits atomic.Int32
	refreshSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshHits.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("refresh request %s content-type=%q", r.Method, r.Header.Get("Content-Type"))
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["grant_type"] != "refresh_token" || body["refresh_token"] != "refresh-old" || body["client_id"] != chatGPTOAuthClientID {
			t.Errorf("refresh body=%v", body)
		}
		if body["refresh_reason"] != "unauthorized_recovery" {
			t.Errorf("refresh_reason=%q", body["refresh_reason"])
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id_token":      newIDTok,
			"access_token":  "access-new",
			"refresh_token": "refresh-new",
		})
	}))
	defer refreshSrv.Close()

	var backendHits atomic.Int32
	var secondAuth atomic.Value
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := backendHits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		if n == 1 {
			if got := r.Header.Get("Authorization"); got != "Bearer access-old" {
				t.Errorf("first Authorization=%q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"expired"}}`)
			return
		}
		secondAuth.Store(r.Header.Get("Authorization"))
		if got := r.Header.Get("chatgpt-account-id"); got != "acct-test" {
			t.Errorf("second account header=%q", got)
		}
		if !strings.Contains(string(raw), `"input"`) {
			t.Errorf("retry body missing input: %s", raw)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: response.output_text.delta\n"+
			`data: {"type":"response.output_text.delta","delta":"OK"}`+"\n\n"+
			"event: response.completed\n"+
			`data: {"type":"response.completed","response":{"status":"completed"}}`+"\n\n")
	}))
	defer backend.Close()

	cfg := ConfigFrom("chatgpt", "gpt-6.2-sol", backend.URL, "", "")
	cfg.chatGPTAllowAnyBase = true
	cfg.chatGPTTokenURL = refreshSrv.URL
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, err := range prov.Stream(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}) {
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
	}
	if backendHits.Load() != 2 {
		t.Fatalf("backend hits=%d, want 2 (401 + retry)", backendHits.Load())
	}
	if refreshHits.Load() != 1 {
		t.Fatalf("refresh hits=%d, want 1", refreshHits.Load())
	}
	if got, _ := secondAuth.Load().(string); got != "Bearer access-new" {
		t.Fatalf("second Authorization=%q", got)
	}

	raw, err := os.ReadFile(authFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["extra_top"] != "keep-top" {
		t.Fatalf("unknown top-level field was lost: %v", doc)
	}
	tokens, _ := doc["tokens"].(map[string]any)
	if tokens["access_token"] != "access-new" || tokens["refresh_token"] != "refresh-new" || tokens["id_token"] != newIDTok {
		t.Fatalf("refreshed tokens not persisted: %v", tokens)
	}
	if tokens["login_owner_id"] != "keep-me" {
		t.Fatalf("unknown token field was lost: %v", tokens)
	}
	if _, err := time.Parse(time.RFC3339Nano, doc["last_refresh"].(string)); err != nil {
		t.Fatalf("last_refresh not updated: %v", doc["last_refresh"])
	}
}

func TestChatGPTProviderProactivelyRefreshesExpiringToken(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv(ChatGPTAuthFileEnv, authFile)
	idTok, accessTok := testChatGPTTokens(t, "access-old", "refresh-old", "acct-test", "user@example.test", "plus", time.Now().Add(time.Minute))
	writeTestChatGPTAuth(t, authFile, idTok, accessTok, "refresh-old")

	var refreshHits atomic.Int32
	refreshSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshHits.Add(1)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["refresh_reason"] != "proactive_expiry" {
			t.Errorf("refresh_reason=%q", body["refresh_reason"])
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id_token":      idTok,
			"access_token":  "access-new",
			"refresh_token": "refresh-new",
		})
	}))
	defer refreshSrv.Close()

	var gotAuth atomic.Value
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: response.completed\n"+
			`data: {"type":"response.completed","response":{"status":"completed"}}`+"\n\n")
	}))
	defer backend.Close()

	cfg := ConfigFrom("chatgpt", "gpt-6.2-sol", backend.URL, "", "")
	cfg.chatGPTAllowAnyBase = true
	cfg.chatGPTTokenURL = refreshSrv.URL
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, err := range prov.Stream(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}) {
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
	}
	if refreshHits.Load() != 1 {
		t.Fatalf("refresh hits=%d, want 1", refreshHits.Load())
	}
	if got, _ := gotAuth.Load().(string); got != "Bearer access-new" {
		t.Fatalf("Authorization=%q", got)
	}
}

func TestChatGPTProviderRefusesCustomBaseByDefault(t *testing.T) {
	t.Setenv(ChatGPTAuthFileEnv, filepath.Join(t.TempDir(), "auth.json"))
	cfg := Config{Format: FormatChatGPT, BaseURL: "https://evil.example/v1", Model: "gpt-6.2-sol"}
	if _, err := cfg.NewProvider(); err == nil || !strings.Contains(err.Error(), DefaultChatGPTBaseURL) {
		t.Fatalf("NewProvider err=%v, want official base URL refusal", err)
	}
	cfg.BaseURL = DefaultChatGPTBaseURL
	if _, err := cfg.NewProvider(); err != nil {
		t.Fatalf("NewProvider with official base: %v", err)
	}
}

func TestChatGPTDeviceLoginFlowPersistsSharedLogin(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv(ChatGPTAuthFileEnv, authFile)

	idTok, _ := testChatGPTTokens(t, "unused", "", "acct-test", "user@example.test", "plus", time.Now().Add(time.Hour))
	var tokenPolls atomic.Int32
	var formSeen atomic.Value
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/accounts/deviceauth/usercode":
			if r.Method != http.MethodPost {
				t.Errorf("usercode method=%s", r.Method)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"device_auth_id":"dev-1","user_code":"ABCD-1234","interval":"1"}`)
		case "/api/accounts/deviceauth/token":
			if tokenPolls.Add(1) == 1 {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":"authorization_pending"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"authorization_code":"code-1","code_challenge":"challenge","code_verifier":"verifier-1"}`)
		case "/oauth/token":
			if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				t.Errorf("token content-type=%q", r.Header.Get("Content-Type"))
			}
			_ = r.ParseForm()
			formSeen.Store(r.PostForm)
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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	login, err := StartChatGPTDeviceLogin(ctx, authSrv.Client(), authSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if login.VerificationURL != authSrv.URL+"/codex/device" || login.UserCode != "ABCD-1234" || login.IntervalSeconds != 1 {
		t.Fatalf("login=%+v", login)
	}
	if _, err := PollChatGPTDeviceLogin(ctx, authSrv.Client(), login); err != ErrChatGPTLoginPending {
		t.Fatalf("first poll err=%v, want pending", err)
	}
	result, err := PollChatGPTDeviceLogin(ctx, authSrv.Client(), login)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Auth.LoggedIn || result.Auth.Email != "user@example.test" || result.Auth.PlanType != "plus" {
		t.Fatalf("login status=%+v", result.Auth)
	}
	form, _ := formSeen.Load().(url.Values)
	for key, want := range map[string]string{
		"grant_type":    "authorization_code",
		"code":          "code-1",
		"code_verifier": "verifier-1",
		"redirect_uri":  authSrv.URL + "/deviceauth/callback",
	} {
		if got := form.Get(key); got != want {
			t.Errorf("token exchange form %s=%q, want %q", key, got, want)
		}
	}
	raw, err := os.ReadFile(authFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		AuthMode string `json:"auth_mode"`
		Tokens   struct {
			IDToken      string `json:"id_token"`
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			AccountID    string `json:"account_id"`
		} `json:"tokens"`
		LastRefresh string `json:"last_refresh"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.AuthMode != "chatgpt" || doc.Tokens.AccessToken != "access-login" || doc.Tokens.RefreshToken != "refresh-login" || doc.Tokens.AccountID != "acct-test" || doc.LastRefresh == "" {
		t.Fatalf("persisted auth=%+v", doc)
	}
	if !ChatGPTAuthAvailable() {
		t.Fatal("ChatGPTAuthAvailable()=false after device login")
	}
}

func TestListChatGPTModels(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv(ChatGPTAuthFileEnv, authFile)
	idTok, accessTok := testChatGPTTokens(t, "access-old", "refresh-old", "acct-test", "user@example.test", "plus", time.Now().Add(time.Hour))
	writeTestChatGPTAuth(t, authFile, idTok, accessTok, "refresh-old")

	var gotPath, gotAuth, gotAccount atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath.Store(r.URL.Path)
		gotAuth.Store(r.Header.Get("Authorization"))
		gotAccount.Store(r.Header.Get("chatgpt-account-id"))
		if got := r.URL.Query().Get("client_version"); got == "" {
			t.Errorf("missing client_version")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"models":[{"slug":"gpt-6.3-astra","context_window":272000},{"slug":"gpt-6.2-sol","context_window":500000}]}`)
	}))
	defer srv.Close()

	models, err := ListChatGPTModels(context.Background(), srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 2 || models[0].ID != "gpt-6.3-astra" || models[0].ContextWindow != 272000 || models[1].ID != "gpt-6.2-sol" {
		t.Fatalf("models=%+v", models)
	}
	if p, _ := gotPath.Load().(string); p != "/models" {
		t.Fatalf("path=%q", p)
	}
	if a, _ := gotAuth.Load().(string); a != "Bearer access-old" {
		t.Fatalf("Authorization=%q", a)
	}
	if a, _ := gotAccount.Load().(string); a != "acct-test" {
		t.Fatalf("account=%q", a)
	}
}
