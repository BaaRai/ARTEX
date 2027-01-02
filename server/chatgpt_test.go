package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
)

var (
	serverSIWCKeyOnce sync.Once
	serverSIWCKey     *rsa.PrivateKey
)

func serverSIWCPrivateKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	serverSIWCKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		serverSIWCKey = k
	})
	return serverSIWCKey
}

type serverFakeSIWC struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu          sync.Mutex
	issuer      string
	nonce       string
	email       string
	subject     string
	accessToken string
	refresh     string
	tokenForms  []url.Values
	revokeForms []url.Values
}

func newServerFakeSIWC(t *testing.T) *serverFakeSIWC {
	t.Helper()
	f := &serverFakeSIWC{
		t:           t,
		key:         serverSIWCPrivateKey(t),
		email:       "server-user@example.test",
		subject:     "auth0|server-user",
		accessToken: "server-access",
		refresh:     "server-refresh",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.issuer,
			"authorization_endpoint":                f.issuer + "/api/accounts/authorize",
			"token_endpoint":                        f.issuer + "/api/accounts/oauth/token",
			"jwks_uri":                              f.issuer + "/.well-known/jwks.json",
			"revocation_endpoint":                   f.issuer + "/api/accounts/oauth/revoke",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		pub := f.key.PublicKey
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kid": "server-kid", "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /api/accounts/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", 400)
			return
		}
		f.mu.Lock()
		f.tokenForms = append(f.tokenForms, r.PostForm)
		clientID := r.PostForm.Get("client_id")
		now := time.Now()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss":   f.issuer,
			"aud":   clientID,
			"sub":   f.subject,
			"email": f.email,
			"iat":   now.Unix(),
			"exp":   now.Add(time.Hour).Unix(),
			"nonce": f.nonce,
		})
		tok.Header["kid"] = "server-kid"
		idToken, err := tok.SignedString(f.key)
		access, refresh := f.accessToken, f.refresh
		f.mu.Unlock()
		if err != nil {
			http.Error(w, "sign failed", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  access,
			"refresh_token": refresh,
			"id_token":      idToken,
			"token_type":    "Bearer",
			"expires_in":    3600,
			"scope":         "chatgpt.tokens.use.direct email offline_access openid profile resource.invoke",
		})
	})
	mux.HandleFunc("POST /api/accounts/oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", 400)
			return
		}
		f.mu.Lock()
		f.revokeForms = append(f.revokeForms, r.PostForm)
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	f.srv = httptest.NewServer(mux)
	f.issuer = f.srv.URL
	t.Cleanup(f.srv.Close)
	return f
}

func seedServerSIWCAccount(t *testing.T, issuer, clientID, email, subject, access, refresh string, plan bool) {
	t.Helper()
	dir := agent.ChatGPTCredentialDir()
	if err := os.MkdirAll(filepath.Join(dir, "accounts"), 0o700); err != nil {
		t.Fatal(err)
	}
	scopes := []string{"openid", "profile", "email", "offline_access", "resource.invoke"}
	if plan {
		scopes = append(scopes, "chatgpt.tokens.use.direct")
	}
	rec := map[string]any{
		"email": email, "issuer": issuer, "subject": subject, "client_id": clientID,
		"ext_agent_host_id": "urn:uuid:11111111-1111-4111-8111-111111111111",
		"id_token":          "seeded-id-token", "access_token": access, "refresh_token": refresh,
		"token_type": "Bearer", "expires_in": 3600, "scopes": scopes, "saved_at": time.Now().UTC().Format(time.RFC3339Nano),
	}
	data, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "accounts", clientID+".json"), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	active, _ := json.MarshalIndent(map[string]any{"client_id": clientID}, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "active.json"), append(active, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setupServerSIWCDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("ARTEX_SIWC_DIR", dir)
	t.Setenv("ARTEX_SIWC_HOST_ID", "")
	agent.SetChatGPTCredentialDir(dir)
	return dir
}

func TestConfigFromProfileChatGPTUsesSIWCAuth(t *testing.T) {
	f := newServerFakeSIWC(t)
	setupServerSIWCDir(t)
	p := &db.LLMProfile{Format: "chatgpt", Model: "", BaseURL: "", Streaming: false}
	if _, ok := configFromProfile(p); ok {
		t.Fatal("configFromProfile succeeded without a SIWC account")
	}
	seedServerSIWCAccount(t, f.issuer, "oaiapp_cfg", "cfg@example.test", "auth0|cfg", "access", "refresh", true)
	cfg, ok := configFromProfile(p)
	if !ok {
		t.Fatal("configFromProfile failed with a plan-enabled SIWC account")
	}
	if cfg.Format != agent.FormatChatGPT || cfg.BaseURL != agent.DefaultChatGPTBaseURL || cfg.Model == "" || !cfg.Stream || cfg.NeedsAPIKey() {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	// A valid ID token without the ChatGPT plan scope is signed in but not usable.
	if _, err := agent.LogoutChatGPT(context.Background(), f.srv.Client(), "oaiapp_cfg"); err != nil {
		t.Fatalf("logout: %v", err)
	}
	seedServerSIWCAccount(t, f.issuer, "oaiapp_cfg", "cfg@example.test", "auth0|cfg", "access", "refresh", false)
	if _, ok := configFromProfile(p); ok {
		t.Fatal("configFromProfile succeeded without chatgpt.tokens.use.direct")
	}
}

func TestChatGPTTestLLMRequiresSIWCAndOfficialBase(t *testing.T) {
	f := newServerFakeSIWC(t)
	setupServerSIWCDir(t)
	s := &Server{}
	resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "chatgpt", "model": "gpt-6.3-astra", "base_url": "", "api_key": "", "streaming": false,
	})
	if resp["ok"] != false || !strings.Contains(fmt.Sprint(resp["error"]), "ChatGPT") {
		t.Fatalf("unauthenticated testLLM = %v", resp)
	}
	seedServerSIWCAccount(t, f.issuer, "oaiapp_test", "test@example.test", "auth0|test", "access", "refresh", true)
	resp = postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "chatgpt", "model": "gpt-6.3-astra", "base_url": "https://evil.example/v1", "api_key": "",
	})
	if resp["ok"] != false || !strings.Contains(fmt.Sprint(resp["error"]), agent.DefaultChatGPTBaseURL) {
		t.Fatalf("custom base testLLM = %v", resp)
	}
	if err := s.checkModelRoute(context.Background(), agent.ConfigFrom("chatgpt", "m", "", "", "")); err != nil {
		t.Fatalf("official base rejected: %v", err)
	}
	if err := s.checkModelRoute(context.Background(), agent.ConfigFrom("chatgpt", "m", "https://evil.example/v1", "", "")); err == nil {
		t.Fatal("custom chatgpt base accepted")
	}
}

func TestChatGPTLoginHandlersAndCallback(t *testing.T) {
	f := newServerFakeSIWC(t)
	setupServerSIWCDir(t)
	s := &Server{siwcIssuer: f.srv.URL}

	// Non-loopback origin cannot provide the required SIWC loopback callback.
	req := httptest.NewRequest(http.MethodPost, "/api/llm/chatgpt/login/start", strings.NewReader(`{}`))
	req.Host = "artex.example.com"
	rec := httptest.NewRecorder()
	s.chatGPTLoginStart(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "127.0.0.1") {
		t.Fatalf("non-loopback start: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/llm/chatgpt/login/start", strings.NewReader(`{}`))
	req.Host = "localhost:8787"
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	s.chatGPTLoginStart(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login start: %d %s", rec.Code, rec.Body.String())
	}
	var start agent.ChatGPTLoginStart
	if err := json.Unmarshal(rec.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	authURL, err := url.Parse(start.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	q := authURL.Query()
	if q.Get("client_id") != "dynamic_agent_client" || q.Get("agent_name_hint") != "ARTEX" ||
		q.Get("redirect_uri") != "http://127.0.0.1:8787/auth/callback" || q.Get("resource") != "https://api.openai.com/v1" ||
		!strings.Contains(q.Get("scope"), "chatgpt.tokens.use.direct") {
		t.Fatalf("authorization URL params = %v", q)
	}
	f.mu.Lock()
	f.nonce = q.Get("nonce")
	f.mu.Unlock()

	handler := s.Handler()
	cb := httptest.NewRequest(http.MethodGet, "/auth/callback?state="+url.QueryEscape(q.Get("state"))+"&code=code-1&client_id=oaiapp_server", nil)
	cbRec := httptest.NewRecorder()
	handler.ServeHTTP(cbRec, cb)
	if cbRec.Code != http.StatusOK || !strings.Contains(cbRec.Body.String(), "ChatGPT sign-in complete") {
		t.Fatalf("callback: %d %s", cbRec.Code, cbRec.Body.String())
	}
	f.mu.Lock()
	forms := append([]url.Values(nil), f.tokenForms...)
	f.mu.Unlock()
	if len(forms) != 1 || forms[0].Get("client_id") != "oaiapp_server" || forms[0].Get("code") != "code-1" {
		t.Fatalf("token forms = %v", forms)
	}

	pollReq := httptest.NewRequest(http.MethodGet, "/api/llm/chatgpt/login/"+start.LoginID, nil)
	pollReq.SetPathValue("id", start.LoginID)
	pollRec := httptest.NewRecorder()
	s.chatGPTLoginPoll(pollRec, pollReq)
	var poll agent.ChatGPTLoginStatus
	if err := json.Unmarshal(pollRec.Body.Bytes(), &poll); err != nil {
		t.Fatal(err)
	}
	if poll.Status != "complete" || poll.Auth == nil || !poll.Auth.LoggedIn || !poll.Auth.PlanEnabled {
		t.Fatalf("poll = %+v", poll)
	}

	statusRec := httptest.NewRecorder()
	s.chatGPTStatus(statusRec, httptest.NewRequest(http.MethodGet, "/api/llm/chatgpt/status", nil))
	var status agent.ChatGPTAuthStatus
	if err := json.Unmarshal(statusRec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if !status.LoggedIn || !status.PlanEnabled || status.ActiveClientID != "oaiapp_server" || status.Email != f.email || len(status.Accounts) != 1 {
		t.Fatalf("status = %+v", status)
	}

	// Invalid callback state must fail without exchanging a code.
	bad := httptest.NewRequest(http.MethodGet, "/auth/callback?state=unknown&code=x", nil)
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, bad)
	if badRec.Code != http.StatusBadRequest || !strings.Contains(badRec.Body.String(), "ChatGPT sign-in failed") {
		t.Fatalf("bad callback: %d %s", badRec.Code, badRec.Body.String())
	}

	// Logout revokes the refresh token and clears local tokens.
	logoutBody := bytes.NewBufferString(`{"client_id":"oaiapp_server"}`)
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/llm/chatgpt/logout", logoutBody)
	logoutRec := httptest.NewRecorder()
	s.chatGPTLogout(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout: %d %s", logoutRec.Code, logoutRec.Body.String())
	}
	var logout struct {
		Revoked bool                    `json:"revoked"`
		Auth    agent.ChatGPTAuthStatus `json:"auth"`
	}
	if err := json.Unmarshal(logoutRec.Body.Bytes(), &logout); err != nil {
		t.Fatal(err)
	}
	if !logout.Revoked || logout.Auth.LoggedIn {
		t.Fatalf("logout response = %+v", logout)
	}
	f.mu.Lock()
	revokes := append([]url.Values(nil), f.revokeForms...)
	f.mu.Unlock()
	if len(revokes) != 1 || revokes[0].Get("client_id") != "oaiapp_server" || revokes[0].Get("token") != "server-refresh" {
		t.Fatalf("revoke forms = %v", revokes)
	}
}

func TestChatGPTActivateAccountHandler(t *testing.T) {
	f := newServerFakeSIWC(t)
	setupServerSIWCDir(t)
	s := &Server{siwcIssuer: f.srv.URL}
	seedServerSIWCAccount(t, f.issuer, "oaiapp_one", "one@example.test", "auth0|one", "a1", "r1", true)
	// Add a second record and select it via the handler.
	dir := agent.ChatGPTCredentialDir()
	rec := map[string]any{
		"email": "two@example.test", "issuer": f.issuer, "subject": "auth0|two", "client_id": "oaiapp_two",
		"ext_agent_host_id": "urn:uuid:22222222-2222-4222-8222-222222222222",
		"id_token":          "id2", "access_token": "a2", "refresh_token": "r2", "token_type": "Bearer",
		"expires_in": 3600, "scopes": []string{"chatgpt.tokens.use.direct", "openid"}, "saved_at": time.Now().UTC().Format(time.RFC3339Nano),
	}
	data, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, "accounts", "oaiapp_two.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/llm/chatgpt/accounts/active", strings.NewReader(`{"client_id":"oaiapp_two"}`))
	recorder := httptest.NewRecorder()
	s.chatGPTActivateAccount(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", recorder.Code, recorder.Body.String())
	}
	status := agent.ChatGPTAuthStatusNow()
	if status.ActiveClientID != "oaiapp_two" || status.Email != "two@example.test" {
		t.Fatalf("active status = %+v", status)
	}
}
