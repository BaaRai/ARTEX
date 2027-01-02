package agent

import (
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

	"github.com/Autumn-27/norma/llm"
	"github.com/golang-jwt/jwt/v5"
)

var (
	siwcTestKeyOnce sync.Once
	siwcTestKey     *rsa.PrivateKey
)

func testSIWCKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	siwcTestKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		siwcTestKey = key
	})
	return siwcTestKey
}

type fakeSIWC struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey
	kid string

	mu               sync.Mutex
	issuer           string
	nonce            string
	subject          string
	email            string
	scope            string
	expiresIn        int
	accessToken      string
	refreshToken     string
	counter          int
	tokenHTTPStatus  int
	tokenErrorCode   string
	revokeHTTPStatus int
	tokenRequests    []url.Values
	revokeRequests   []url.Values
	responsesBodies  []map[string]any
	responsesAuth    []string
	modelsAuth       []string
}

func newFakeSIWC(t *testing.T) *fakeSIWC {
	t.Helper()
	f := &fakeSIWC{
		t:            t,
		key:          testSIWCKey(t),
		kid:          "siwc-test-kid",
		nonce:        "",
		subject:      "auth0|siwc-test-user",
		email:        "user@example.test",
		scope:        siwcScopes,
		expiresIn:    3600,
		accessToken:  "siwc-access-0",
		refreshToken: "siwc-refresh-0",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", f.handleDiscovery)
	mux.HandleFunc("GET /.well-known/jwks.json", f.handleJWKS)
	mux.HandleFunc("POST /api/accounts/oauth/token", f.handleToken)
	mux.HandleFunc("POST /api/accounts/oauth/revoke", f.handleRevoke)
	mux.HandleFunc("GET /v1/models", f.handleModels)
	mux.HandleFunc("POST /v1/responses", f.handleResponses)
	f.srv = httptest.NewServer(mux)
	f.issuer = f.srv.URL
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSIWC) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                f.issuer,
		"authorization_endpoint":                f.issuer + "/api/accounts/authorize",
		"token_endpoint":                        f.issuer + "/api/accounts/oauth/token",
		"jwks_uri":                              f.issuer + "/.well-known/jwks.json",
		"revocation_endpoint":                   f.issuer + "/api/accounts/oauth/revoke",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (f *fakeSIWC) handleJWKS(w http.ResponseWriter, r *http.Request) {
	pub := f.key.PublicKey
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{{
			"kid": f.kid,
			"kty": "RSA",
			"alg": "RS256",
			"use": "sig",
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	})
}

func (f *fakeSIWC) signClaims(claims jwt.MapClaims) string {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = f.kid
	signed, err := tok.SignedString(f.key)
	if err != nil {
		f.t.Fatalf("sign ID token: %v", err)
	}
	return signed
}

func (f *fakeSIWC) signIDTokenLocked(nonce, clientID, subject, email string) string {
	now := time.Now()
	return f.signClaims(jwt.MapClaims{
		"iss":   f.issuer,
		"aud":   clientID,
		"sub":   subject,
		"email": email,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
		"nonce": nonce,
		"sid":   "session-test",
	})
}

func (f *fakeSIWC) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	form := r.PostForm
	f.mu.Lock()
	f.tokenRequests = append(f.tokenRequests, cloneValues(form))
	status := f.tokenHTTPStatus
	errCode := f.tokenErrorCode
	if status != 0 {
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": errCode})
		return
	}
	f.counter++
	access := fmt.Sprintf("siwc-access-%d", f.counter)
	refresh := fmt.Sprintf("siwc-refresh-%d", f.counter)
	f.accessToken = access
	f.refreshToken = refresh
	scope := f.scope
	expiresIn := f.expiresIn
	idToken := ""
	if form.Get("grant_type") == "authorization_code" {
		idToken = f.signIDTokenLocked(f.nonce, form.Get("client_id"), f.subject, f.email)
	}
	f.mu.Unlock()
	resp := map[string]any{
		"access_token":  access,
		"refresh_token": refresh,
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
		"scope":         scope,
	}
	if idToken != "" {
		resp["id_token"] = idToken
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeSIWC) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.revokeRequests = append(f.revokeRequests, cloneValues(r.PostForm))
	status := f.revokeHTTPStatus
	f.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (f *fakeSIWC) authorized(r *http.Request) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	auth := r.Header.Get("Authorization")
	return strings.HasPrefix(auth, "Bearer ") && strings.TrimPrefix(auth, "Bearer ") == f.accessToken
}

func (f *fakeSIWC) handleModels(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.modelsAuth = append(f.modelsAuth, r.Header.Get("Authorization"))
	f.mu.Unlock()
	if !f.authorized(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"unauthorized","code":"invalid_token"}}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	time.Sleep(10 * time.Millisecond)
	_, _ = w.Write([]byte(`{"models":[
		{"slug":"gpt-6.2-sol","display_name":"GPT-6.2-Sol","visibility":"list","context_window":500000},
		{"slug":"hidden-model","display_name":"Hidden","visibility":"hidden"},
		{"slug":"gpt-6.3-astra","display_name":"GPT-6.3-Astra","visibility":"list","context_window":272000}
	]}`))
}

func (f *fakeSIWC) handleResponses(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.responsesAuth = append(f.responsesAuth, r.Header.Get("Authorization"))
	f.mu.Unlock()
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.responsesBodies = append(f.responsesBodies, body)
	f.mu.Unlock()
	if !f.authorized(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"unauthorized","code":"invalid_token"}}`))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = w.Write([]byte("event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}\n\n"))
	_, _ = w.Write([]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n"))
}

func (f *fakeSIWC) tokenForms() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]url.Values, len(f.tokenRequests))
	copy(out, f.tokenRequests)
	return out
}

func (f *fakeSIWC) setNonce(n string) {
	f.mu.Lock()
	f.nonce = n
	f.mu.Unlock()
}

func (f *fakeSIWC) setAccess(tok string) {
	f.mu.Lock()
	f.accessToken = tok
	f.mu.Unlock()
}

func (f *fakeSIWC) lastBody() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.responsesBodies) == 0 {
		return nil
	}
	return f.responsesBodies[len(f.responsesBodies)-1]
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

func setupSIWCTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("ARTEX_SIWC_DIR", dir)
	t.Setenv("ARTEX_SIWC_HOST_ID", "")
	return dir
}

func seedSIWCAccount(t *testing.T, f *fakeSIWC, clientID, email, subject, access, refresh string, savedAt time.Time, expiresIn int, scopes []string) *siwcAccount {
	t.Helper()
	hostID, err := readSIWCHostID(true)
	if err != nil {
		t.Fatalf("readSIWCHostID: %v", err)
	}
	st := chatGPTStoreFor(ChatGPTCredentialDir(), f.issuer)
	a := &siwcAccount{
		Email:          email,
		Issuer:         f.issuer,
		Subject:        subject,
		ClientID:       clientID,
		ExtAgentHostID: hostID,
		IDToken:        "saved-id-token",
		AccessToken:    access,
		RefreshToken:   refresh,
		TokenType:      "Bearer",
		ExpiresIn:      expiresIn,
		Scopes:         append([]string(nil), scopes...),
		SavedAt:        savedAt,
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := st.saveAccountLocked(a); err != nil {
		t.Fatalf("saveAccountLocked: %v", err)
	}
	if err := st.writeActiveLocked(clientID); err != nil {
		t.Fatalf("writeActiveLocked: %v", err)
	}
	return a
}

func readSeededAccount(t *testing.T, f *fakeSIWC, clientID string) *siwcAccount {
	t.Helper()
	st := chatGPTStoreFor(ChatGPTCredentialDir(), f.issuer)
	st.mu.Lock()
	defer st.mu.Unlock()
	a, err := st.loadAccountLocked(clientID)
	if err != nil {
		t.Fatalf("loadAccountLocked: %v", err)
	}
	return a
}

func parseAuthURL(t *testing.T, raw string) (*url.URL, url.Values) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse auth URL: %v", err)
	}
	return u, u.Query()
}

func TestConfigFromAndValidateChatGPT(t *testing.T) {
	t.Setenv("ARTEX_SIWC_DIR", t.TempDir())
	c := ConfigFrom("chatgpt", "", "", "sk-ignored", "")
	if c.Format != FormatChatGPT {
		t.Fatalf("format = %v, want FormatChatGPT", c.Format)
	}
	if c.BaseURL != "https://api.openai.com/v1" {
		t.Fatalf("base_url = %q", c.BaseURL)
	}
	if c.Model == "" || c.APIKey != "" || !c.Stream || c.Provider() != "chatgpt" || c.NeedsAPIKey() {
		t.Fatalf("unexpected config: %+v provider=%q needsKey=%v", c, c.Provider(), c.NeedsAPIKey())
	}
	if got := ConfigFrom("chatgpt", "gpt-6.3-astra", "https://api.openai.com/v1/responses/", "", "").BaseURL; got != DefaultChatGPTBaseURL {
		t.Fatalf("normalized base = %q", got)
	}
	for _, raw := range []string{
		"https://api.openai.com/v1",
		"https://api.openai.com/v1/",
	} {
		if !IsChatGPTBaseURL(raw) {
			t.Errorf("IsChatGPTBaseURL(%q) = false", raw)
		}
	}
	for _, raw := range []string{
		"",
		"http://api.openai.com/v1",
		"https://api.openai.com/v1/responses",
		"https://chatgpt.com/backend-api/codex",
		"https://api.openai.com:8443/v1",
		"https://api.openai.com/v1?x=1",
		"https://api.openai.com.evil.example/v1",
	} {
		if IsChatGPTBaseURL(raw) {
			t.Errorf("IsChatGPTBaseURL(%q) = true", raw)
		}
	}
	for _, raw := range []string{
		"http://127.0.0.1:8787/auth/callback",
		"http://127.0.0.1/auth/callback",
		"http://127.0.0.1:65535/auth/callback",
	} {
		if err := ValidateSIWCRedirectURI(raw); err != nil {
			t.Errorf("ValidateSIWCRedirectURI(%q) = %v", raw, err)
		}
	}
	for _, raw := range []string{
		"",
		"https://127.0.0.1:8787/auth/callback",
		"http://localhost:8787/auth/callback",
		"http://127.0.0.1:8787/oauth/callback",
		"http://127.0.0.1:8787/auth/callback?x=1",
		"http://127.0.0.1:0/auth/callback",
		"http://127.0.0.1:99999/auth/callback",
	} {
		if err := ValidateSIWCRedirectURI(raw); err == nil {
			t.Errorf("ValidateSIWCRedirectURI(%q) accepted", raw)
		}
	}
}

func TestFromEnvChatGPTRequiresSIWCAccount(t *testing.T) {
	f := newFakeSIWC(t)
	setupSIWCTestDir(t)
	t.Setenv("ARTEX_LLM_PROVIDER", "chatgpt")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("OPENAI_API_KEY", "sk-should-not-be-used")

	if _, ok := FromEnv(); ok {
		t.Fatal("FromEnv succeeded without a SIWC account")
	}
	seedSIWCAccount(t, f, "oaiapp_envtest", "env@example.test", "auth0|envtest", "access", "refresh", time.Now().UTC(), 3600, strings.Fields(siwcScopes))
	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv failed with a plan-enabled SIWC account")
	}
	if c.Format != FormatChatGPT || c.BaseURL != DefaultChatGPTBaseURL || c.APIKey != "" || !c.Stream {
		t.Fatalf("unexpected env config: %+v", c)
	}
}

func TestSIWCLoginFlowProviderAndModelList(t *testing.T) {
	f := newFakeSIWC(t)
	dir := setupSIWCTestDir(t)
	ctx := context.Background()

	start, err := StartChatGPTLogin(ctx, f.srv.Client(), "http://127.0.0.1:8787/auth/callback", "", f.issuer)
	if err != nil {
		t.Fatalf("StartChatGPTLogin: %v", err)
	}
	u, q := parseAuthURL(t, start.AuthorizationURL)
	if !strings.HasPrefix(u.String(), f.issuer+"/api/accounts/authorize?") {
		t.Fatalf("auth URL = %s", u)
	}
	hostID, err := readSIWCHostID(false)
	if err != nil || !validSIWCHostID(hostID) {
		t.Fatalf("host id = %q err=%v", hostID, err)
	}
	checks := map[string]string{
		"client_id":             siwcDynamicClient,
		"agent_name_hint":       "ARTEX",
		"ext_agent_host_id":     hostID,
		"response_type":         "code",
		"redirect_uri":          "http://127.0.0.1:8787/auth/callback",
		"scope":                 siwcScopes,
		"resource":              siwcResource,
		"code_challenge_method": "S256",
	}
	for k, want := range checks {
		if got := q.Get(k); got != want {
			t.Errorf("auth param %s = %q, want %q", k, got, want)
		}
	}
	if q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge") == "" {
		t.Fatal("auth URL missing state/nonce/code_challenge")
	}
	siwcLoginMu.Lock()
	sess := siwcLoginsByID[start.LoginID]
	siwcLoginMu.Unlock()
	if sess == nil || pkceChallenge(sess.CodeVerifier) != q.Get("code_challenge") {
		t.Fatal("PKCE challenge does not match the pending verifier")
	}
	f.setNonce(q.Get("nonce"))
	res := HandleChatGPTCallback(ctx, f.srv.Client(), url.Values{
		"state":     {q.Get("state")},
		"code":      {"auth-code-1"},
		"client_id": {"oaiapp_testclient"},
	})
	if !res.OK {
		t.Fatalf("callback failed: %s", res.Message)
	}
	if res.Email != f.email {
		t.Fatalf("email = %q", res.Email)
	}
	poll := PollChatGPTLogin(start.LoginID)
	if poll.Status != "complete" || poll.Auth == nil || !poll.Auth.LoggedIn || !poll.Auth.PlanEnabled {
		t.Fatalf("poll = %+v", poll)
	}
	forms := f.tokenForms()
	if len(forms) != 1 {
		t.Fatalf("token requests = %d", len(forms))
	}
	form := forms[0]
	for k, want := range map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     "oaiapp_testclient",
		"code":          "auth-code-1",
		"code_verifier": sess.CodeVerifier,
		"redirect_uri":  "http://127.0.0.1:8787/auth/callback",
		"resource":      siwcResource,
	} {
		if got := form.Get(k); got != want {
			t.Errorf("token form %s = %q, want %q", k, got, want)
		}
	}
	if _, exists := form["client_secret"]; exists {
		t.Fatal("public OSS client sent a client_secret")
	}

	// Protected credential files and directory permissions.
	for path, wantMode := range map[string]os.FileMode{
		dir:                               0o700,
		filepath.Join(dir, "host.json"):   0o600,
		filepath.Join(dir, "active.json"): 0o600,
		filepath.Join(dir, "accounts", "oaiapp_testclient.json"): 0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != wantMode {
			t.Errorf("%s mode = %o, want %o", path, info.Mode().Perm(), wantMode)
		}
	}
	account := readSeededAccount(t, f, "oaiapp_testclient")
	if account.Email != f.email || account.Subject != f.subject || account.Issuer != f.issuer ||
		account.AccessToken == "" || account.RefreshToken == "" || account.IDToken == "" ||
		!account.planEnabled() || account.ExtAgentHostID != hostID {
		t.Fatalf("stored account = %+v", account)
	}
	if !ChatGPTAuthAvailable() {
		t.Fatal("ChatGPTAuthAvailable = false after login")
	}

	// Provider contract: bearer auth, streaming, additional_tools, unsupported
	// fields stripped, system-role input converted to developer.
	cfg := Config{
		Format:              FormatChatGPT,
		Model:               "gpt-6.3-astra",
		BaseURL:             f.srv.URL + "/v1",
		Stream:              true,
		chatGPTAllowAnyBase: true,
		chatGPTIssuer:       f.srv.URL,
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	temp := 0.2
	req := llm.CompletionRequest{
		System: []string{"host system prompt"},
		Messages: []llm.Message{
			{Role: llm.Role("system"), Content: []llm.ContentBlock{llm.TextBlock("legacy system input")}},
			llm.UserText("ping"),
		},
		Tools: []llm.ToolSchema{{
			Name:        "ping",
			Description: "Return pong",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		}},
		MaxTokens:   123,
		Temperature: &temp,
	}
	var reply strings.Builder
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			t.Fatalf("provider stream: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			reply.WriteString(ev.Text)
		}
	}
	if reply.String() != "OK" {
		t.Fatalf("reply = %q", reply.String())
	}
	f.mu.Lock()
	if len(f.responsesAuth) == 0 || f.responsesAuth[len(f.responsesAuth)-1] != "Bearer "+f.accessToken {
		f.mu.Unlock()
		t.Fatalf("response Authorization = %v", f.responsesAuth)
	}
	f.mu.Unlock()
	body := f.lastBody()
	if body == nil {
		t.Fatal("no Responses body captured")
	}
	if body["store"] != false || body["stream"] != true {
		t.Errorf("store/stream = %v/%v", body["store"], body["stream"])
	}
	for _, field := range []string{"max_output_tokens", "temperature", "tools"} {
		if _, exists := body[field]; exists {
			t.Errorf("unsupported/top-level field %s was not removed", field)
		}
	}
	input, ok := body["input"].([]any)
	if !ok || len(input) < 2 {
		t.Fatalf("input = %#v", body["input"])
	}
	additional, ok := input[0].(map[string]any)
	if !ok || additional["type"] != "additional_tools" || additional["role"] != "developer" {
		t.Fatalf("first input item = %#v", input[0])
	}
	tools, _ := additional["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "ping" {
		t.Fatalf("additional tools = %#v", additional["tools"])
	}
	foundDeveloperInput := false
	for _, item := range input {
		m, _ := item.(map[string]any)
		if m == nil {
			continue
		}
		if m["role"] == "system" {
			t.Fatalf("system-role input item survived: %#v", m)
		}
		if m["role"] == "developer" && m["content"] == "legacy system input" {
			foundDeveloperInput = true
		}
	}
	if !foundDeveloperInput {
		t.Fatal("system-role input was not converted to a developer message")
	}

	models, err := ListChatGPTModels(ctx, f.srv.URL+"/v1", f.srv.Client())
	if err != nil {
		t.Fatalf("ListChatGPTModels: %v", err)
	}
	if len(models) != 2 || models[0].ID != "gpt-6.2-sol" || models[1].ID != "gpt-6.3-astra" || models[1].ContextWindow != 272000 {
		t.Fatalf("models = %+v", models)
	}
}

func TestSIWCReauthorizationAndCallbackValidation(t *testing.T) {
	f := newFakeSIWC(t)
	setupSIWCTestDir(t)
	ctx := context.Background()
	seedSIWCAccount(t, f, "oaiapp_existing", "existing@example.test", "auth0|existing", "old-access", "old-refresh", time.Now().UTC(), 3600, strings.Fields(siwcScopes))

	// Reauthorization uses saved client_id, id_token_hint, login_hint, and omits
	// agent_name_hint. Identity mismatch must not overwrite credentials.
	start, err := StartChatGPTLogin(ctx, f.srv.Client(), "http://127.0.0.1:8787/auth/callback", "oaiapp_existing", f.issuer)
	if err != nil {
		t.Fatalf("StartChatGPTLogin reauth: %v", err)
	}
	_, q := parseAuthURL(t, start.AuthorizationURL)
	if q.Get("client_id") != "oaiapp_existing" || q.Get("agent_name_hint") != "" ||
		q.Get("id_token_hint") != "saved-id-token" || q.Get("login_hint") != "existing@example.test" {
		t.Fatalf("reauth params = %v", q)
	}
	f.setNonce(q.Get("nonce"))
	f.mu.Lock()
	f.subject = "auth0|different-user"
	f.mu.Unlock()
	res := HandleChatGPTCallback(ctx, f.srv.Client(), url.Values{
		"state": {q.Get("state")},
		"code":  {"reauth-code"},
	})
	if res.OK {
		t.Fatal("callback accepted a mismatched ID token subject")
	}
	unchanged := readSeededAccount(t, f, "oaiapp_existing")
	if unchanged.AccessToken != "old-access" || unchanged.RefreshToken != "old-refresh" {
		t.Fatalf("failed reauth overwrote credentials: %+v", unchanged)
	}

	// Restore identity and complete reauthorization.
	f.mu.Lock()
	f.subject = "auth0|existing"
	f.mu.Unlock()
	start, err = StartChatGPTLogin(ctx, f.srv.Client(), "http://127.0.0.1:8787/auth/callback", "oaiapp_existing", f.issuer)
	if err != nil {
		t.Fatalf("StartChatGPTLogin reauth 2: %v", err)
	}
	_, q = parseAuthURL(t, start.AuthorizationURL)
	f.setNonce(q.Get("nonce"))
	res = HandleChatGPTCallback(ctx, f.srv.Client(), url.Values{
		"state": {q.Get("state")},
		"code":  {"reauth-code-2"},
	})
	if !res.OK {
		t.Fatalf("reauth callback failed: %s", res.Message)
	}
	forms := f.tokenForms()
	if got := forms[len(forms)-1].Get("client_id"); got != "oaiapp_existing" {
		t.Fatalf("reauth token client_id = %q", got)
	}
	updated := readSeededAccount(t, f, "oaiapp_existing")
	if updated.AccessToken == "old-access" || updated.RefreshToken == "old-refresh" || updated.Subject != "auth0|existing" {
		t.Fatalf("updated account = %+v", updated)
	}

	beforeForms := len(f.tokenForms())
	// Different client_id on a saved account is rejected before token exchange.
	start, err = StartChatGPTLogin(ctx, f.srv.Client(), "http://127.0.0.1:8787/auth/callback", "oaiapp_existing", f.issuer)
	if err != nil {
		t.Fatalf("start reauth mismatch: %v", err)
	}
	_, q = parseAuthURL(t, start.AuthorizationURL)
	res = HandleChatGPTCallback(ctx, f.srv.Client(), url.Values{
		"state":     {q.Get("state")},
		"code":      {"code"},
		"client_id": {"oaiapp_other"},
	})
	if res.OK {
		t.Fatal("callback accepted a different client_id for saved account")
	}
	if len(f.tokenForms()) != beforeForms {
		t.Fatal("token exchange happened despite client_id mismatch")
	}

	// Declined consent: validate state, do not exchange code.
	start, err = StartChatGPTLogin(ctx, f.srv.Client(), "http://127.0.0.1:8787/auth/callback", "", f.issuer)
	if err != nil {
		t.Fatalf("start new for deny: %v", err)
	}
	_, q = parseAuthURL(t, start.AuthorizationURL)
	res = HandleChatGPTCallback(ctx, f.srv.Client(), url.Values{
		"state": {q.Get("state")},
		"error": {"access_denied"},
	})
	if res.OK || len(f.tokenForms()) != beforeForms {
		t.Fatal("access_denied exchanged a code or succeeded")
	}

	// New registration callback without an issued client_id is incomplete.
	start, err = StartChatGPTLogin(ctx, f.srv.Client(), "http://127.0.0.1:8787/auth/callback", "", f.issuer)
	if err != nil {
		t.Fatalf("start new missing client id: %v", err)
	}
	_, q = parseAuthURL(t, start.AuthorizationURL)
	res = HandleChatGPTCallback(ctx, f.srv.Client(), url.Values{
		"state": {q.Get("state")},
		"code":  {"code"},
	})
	if res.OK || len(f.tokenForms()) != beforeForms {
		t.Fatal("new registration without issued client_id succeeded or exchanged code")
	}
}

func TestSIWCBadIDTokensRejected(t *testing.T) {
	f := newFakeSIWC(t)
	setupSIWCTestDir(t)
	ctx := context.Background()
	st := chatGPTStoreFor(ChatGPTCredentialDir(), f.issuer)
	st.mu.Lock()
	d, err := st.discoveryLocked(ctx, f.srv.Client(), f.issuer)
	if err != nil {
		st.mu.Unlock()
		t.Fatal(err)
	}
	st.mu.Unlock()
	now := time.Now()
	base := func() jwt.MapClaims {
		return jwt.MapClaims{
			"iss":   f.issuer,
			"aud":   "oaiapp_aud",
			"sub":   "auth0|sub",
			"email": "u@example.test",
			"iat":   now.Unix(),
			"exp":   now.Add(time.Hour).Unix(),
			"nonce": "expected-nonce",
		}
	}
	valid := f.signClaims(base())
	st.mu.Lock()
	_, err = st.verifyIDTokenLocked(ctx, f.srv.Client(), d, "oaiapp_aud", valid, "expected-nonce")
	st.mu.Unlock()
	if err != nil {
		t.Fatalf("valid ID token rejected: %v", err)
	}
	for name, mutate := range map[string]func(jwt.MapClaims){
		"nonce":  func(c jwt.MapClaims) { c["nonce"] = "wrong" },
		"aud":    func(c jwt.MapClaims) { c["aud"] = "other-client" },
		"issuer": func(c jwt.MapClaims) { c["iss"] = "https://evil.example" },
		"expired": func(c jwt.MapClaims) {
			c["iat"] = now.Add(-2 * time.Hour).Unix()
			c["exp"] = now.Add(-time.Hour).Unix()
		},
		"missing-sub": func(c jwt.MapClaims) { c["sub"] = "" },
	} {
		claims := base()
		mutate(claims)
		tok := f.signClaims(claims)
		st.mu.Lock()
		_, err := st.verifyIDTokenLocked(ctx, f.srv.Client(), d, "oaiapp_aud", tok, "expected-nonce")
		st.mu.Unlock()
		if err == nil {
			t.Errorf("%s ID token was accepted", name)
		}
	}
}

func TestSIWCProactiveRefreshAndRotatingStorage(t *testing.T) {
	f := newFakeSIWC(t)
	setupSIWCTestDir(t)
	ctx := context.Background()
	seedSIWCAccount(t, f, "oaiapp_refresh", "refresh@example.test", "auth0|refresh", "old-access", "old-refresh", time.Now().UTC().Add(-10*time.Minute), 60, strings.Fields(siwcScopes))
	f.setAccess("server-expects-refreshed")
	cfg := Config{Format: FormatChatGPT, Model: "gpt-6.3-astra", BaseURL: f.srv.URL + "/v1", Stream: true, chatGPTAllowAnyBase: true, chatGPTIssuer: f.issuer}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	for _, err := range prov.Stream(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}) {
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
	}
	forms := f.tokenForms()
	if len(forms) != 1 {
		t.Fatalf("refresh requests = %d", len(forms))
	}
	form := forms[0]
	for k, want := range map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     "oaiapp_refresh",
		"refresh_token": "old-refresh",
		"resource":      siwcResource,
	} {
		if got := form.Get(k); got != want {
			t.Errorf("refresh form %s = %q, want %q", k, got, want)
		}
	}
	if form.Get("scope") != "" {
		t.Errorf("refresh form sent scope=%q, want omitted", form.Get("scope"))
	}
	a := readSeededAccount(t, f, "oaiapp_refresh")
	if a.AccessToken == "old-access" || a.RefreshToken == "old-refresh" {
		t.Fatalf("rotated credentials not stored: %+v", a)
	}
	if a.IDToken != "saved-id-token" {
		t.Fatalf("ID token hint was not retained: %q", a.IDToken)
	}
	if !a.planEnabled() {
		t.Fatal("scopes lost after refresh")
	}
	f.mu.Lock()
	gotAuth := f.responsesAuth[len(f.responsesAuth)-1]
	f.mu.Unlock()
	if gotAuth != "Bearer "+a.AccessToken {
		t.Fatalf("response auth = %q, want refreshed token", gotAuth)
	}
}

func TestSIWC401ForceRefreshAndBodyReplay(t *testing.T) {
	f := newFakeSIWC(t)
	setupSIWCTestDir(t)
	ctx := context.Background()
	seedSIWCAccount(t, f, "oaiapp_401", "401@example.test", "auth0|401", "stale-access", "refresh-old", time.Now().UTC(), 3600, strings.Fields(siwcScopes))
	f.setAccess("server-expects-new")
	cfg := Config{Format: FormatChatGPT, Model: "gpt-6.3-astra", BaseURL: f.srv.URL + "/v1", Stream: true, chatGPTAllowAnyBase: true, chatGPTIssuer: f.issuer}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	for _, err := range prov.Stream(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}) {
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
	}
	f.mu.Lock()
	auths := append([]string(nil), f.responsesAuth...)
	bodies := len(f.responsesBodies)
	f.mu.Unlock()
	if len(auths) != 2 || auths[0] != "Bearer stale-access" || auths[1] == "Bearer stale-access" {
		t.Fatalf("response auths = %v", auths)
	}
	if bodies != 2 {
		t.Fatalf("responses attempts = %d, want 2", bodies)
	}
	if len(f.tokenForms()) != 1 {
		t.Fatalf("refresh requests = %d", len(f.tokenForms()))
	}
	a := readSeededAccount(t, f, "oaiapp_401")
	if a.RefreshToken == "refresh-old" || a.AccessToken == "stale-access" {
		t.Fatalf("credentials not rotated after 401: %+v", a)
	}
}

func TestSIWCRefreshUnusableClearsTokens(t *testing.T) {
	f := newFakeSIWC(t)
	setupSIWCTestDir(t)
	ctx := context.Background()
	seedSIWCAccount(t, f, "oaiapp_badrefresh", "bad@example.test", "auth0|bad", "expired-access", "bad-refresh", time.Now().UTC().Add(-time.Hour), 60, strings.Fields(siwcScopes))
	f.mu.Lock()
	f.tokenHTTPStatus = http.StatusBadRequest
	f.tokenErrorCode = "invalid_grant"
	f.mu.Unlock()
	if _, err := ListChatGPTModels(ctx, f.srv.URL+"/v1", f.srv.Client()); err == nil {
		t.Fatal("ListChatGPTModels succeeded with an unusable refresh token")
	}
	a := readSeededAccount(t, f, "oaiapp_badrefresh")
	if a.AccessToken != "" || a.RefreshToken != "" || a.IDToken != "" {
		t.Fatalf("unusable tokens were retained: %+v", a)
	}
	if a.ClientID != "oaiapp_badrefresh" || a.Email != "bad@example.test" || a.Subject != "auth0|bad" {
		t.Fatalf("account mapping was not retained: %+v", a)
	}
	if ChatGPTAuthAvailable() {
		t.Fatal("ChatGPTAuthAvailable true after unusable refresh")
	}
	status := ChatGPTAuthStatusNow()
	if status.LoggedIn || status.PlanEnabled {
		t.Fatalf("status after unusable refresh = %+v", status)
	}
}

func TestSIWCAccountsSwitchAndLogout(t *testing.T) {
	f := newFakeSIWC(t)
	setupSIWCTestDir(t)
	ctx := context.Background()
	seedSIWCAccount(t, f, "oaiapp_a", "a@example.test", "auth0|a", "access-a", "refresh-a", time.Now().UTC(), 3600, strings.Fields(siwcScopes))
	st := chatGPTStoreFor(ChatGPTCredentialDir(), f.issuer)
	hostID, _ := readSIWCHostID(false)
	st.mu.Lock()
	// Add a second account without changing the active pointer.
	b := &siwcAccount{Email: "b@example.test", Issuer: f.issuer, Subject: "auth0|b", ClientID: "oaiapp_b", ExtAgentHostID: hostID,
		IDToken: "id-b", AccessToken: "access-b", RefreshToken: "refresh-b", TokenType: "Bearer", ExpiresIn: 3600, Scopes: strings.Fields(siwcScopes), SavedAt: time.Now().UTC()}
	if err := st.saveAccountLocked(b); err != nil {
		st.mu.Unlock()
		t.Fatal(err)
	}
	st.mu.Unlock()
	status := ChatGPTAuthStatusNow()
	if len(status.Accounts) != 2 || status.ActiveClientID != "oaiapp_a" {
		t.Fatalf("initial status = %+v", status)
	}
	status, err := SetChatGPTActiveAccount("oaiapp_b")
	if err != nil {
		t.Fatalf("SetChatGPTActiveAccount: %v", err)
	}
	if status.ActiveClientID != "oaiapp_b" || status.Email != "b@example.test" {
		t.Fatalf("switched status = %+v", status)
	}
	res, err := LogoutChatGPT(ctx, f.srv.Client(), "oaiapp_b")
	if err != nil {
		t.Fatalf("LogoutChatGPT: %v", err)
	}
	if !res.Revoked || res.Warning != "" {
		t.Fatalf("logout result = %+v", res)
	}
	f.mu.Lock()
	revokes := append([]url.Values(nil), f.revokeRequests...)
	f.mu.Unlock()
	if len(revokes) != 1 || revokes[0].Get("token") != "refresh-b" || revokes[0].Get("token_type_hint") != "refresh_token" || revokes[0].Get("client_id") != "oaiapp_b" {
		t.Fatalf("revocation form = %v", revokes)
	}
	signedOut := readSeededAccount(t, f, "oaiapp_b")
	if signedOut.AccessToken != "" || signedOut.RefreshToken != "" || signedOut.IDToken != "" || signedOut.Email != "b@example.test" || signedOut.Subject != "auth0|b" {
		t.Fatalf("signed-out record = %+v", signedOut)
	}
	if _, err := SetChatGPTActiveAccount("oaiapp_a"); err != nil {
		t.Fatalf("switch back: %v", err)
	}
	if !ChatGPTAuthAvailable() {
		t.Fatal("active signed-in account unavailable after switching back")
	}
}

func TestSIWCInvalidGrantRetainsIssuedClient(t *testing.T) {
	f := newFakeSIWC(t)
	setupSIWCTestDir(t)
	ctx := context.Background()
	f.mu.Lock()
	f.tokenHTTPStatus = http.StatusBadRequest
	f.tokenErrorCode = "invalid_grant"
	f.mu.Unlock()
	start, err := StartChatGPTLogin(ctx, f.srv.Client(), "http://127.0.0.1:8787/auth/callback", "", f.issuer)
	if err != nil {
		t.Fatal(err)
	}
	_, q := parseAuthURL(t, start.AuthorizationURL)
	res := HandleChatGPTCallback(ctx, f.srv.Client(), url.Values{
		"state":     {q.Get("state")},
		"code":      {"bad-code"},
		"client_id": {"oaiapp_retry"},
	})
	if res.OK {
		t.Fatal("invalid_grant callback succeeded")
	}
	placeholder := readSeededAccount(t, f, "oaiapp_retry")
	if placeholder.AccessToken != "" || placeholder.RefreshToken != "" || placeholder.Subject != "" || placeholder.ClientID != "oaiapp_retry" {
		t.Fatalf("placeholder record = %+v", placeholder)
	}
	// Clear the injected failure and retry with the retained issued client ID.
	f.mu.Lock()
	f.tokenHTTPStatus = 0
	f.tokenErrorCode = ""
	f.mu.Unlock()
	start, err = StartChatGPTLogin(ctx, f.srv.Client(), "http://127.0.0.1:8787/auth/callback", "oaiapp_retry", f.issuer)
	if err != nil {
		t.Fatalf("restart after invalid_grant: %v", err)
	}
	_, q = parseAuthURL(t, start.AuthorizationURL)
	if q.Get("client_id") != "oaiapp_retry" || q.Get("agent_name_hint") != "" {
		t.Fatalf("retry auth params = %v", q)
	}
	f.setNonce(q.Get("nonce"))
	res = HandleChatGPTCallback(ctx, f.srv.Client(), url.Values{
		"state": {q.Get("state")},
		"code":  {"good-code"},
	})
	if !res.OK {
		t.Fatalf("retry callback failed: %s", res.Message)
	}
	completed := readSeededAccount(t, f, "oaiapp_retry")
	if completed.AccessToken == "" || completed.Subject == "" || !completed.planEnabled() {
		t.Fatalf("completed retry record = %+v", completed)
	}
}

func TestSIWCProviderCompleteUsesStreaming(t *testing.T) {
	f := newFakeSIWC(t)
	setupSIWCTestDir(t)
	f.mu.Lock()
	access, refresh := f.accessToken, f.refreshToken
	f.mu.Unlock()
	seedSIWCAccount(t, f, "oaiapp_complete", "user@example.test", "auth0|complete", access, refresh, time.Now().UTC(), 3600, []string{siwcPlanScope, "offline_access"})

	cfg := Config{
		Format:              FormatChatGPT,
		Model:               "gpt-6.3-astra",
		BaseURL:             f.srv.URL + "/v1",
		Stream:              true,
		chatGPTAllowAnyBase: true,
		chatGPTIssuer:       f.srv.URL,
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	msg, stopReason, _, err := prov.Complete(context.Background(), llm.CompletionRequest{
		System:   []string{"complete test"},
		Messages: []llm.Message{llm.UserText("ping")},
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	var text strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockText {
			text.WriteString(block.Text)
		}
	}
	if text.String() != "OK" {
		t.Fatalf("Complete reply = %q, want OK", text.String())
	}
	if stopReason != "end_turn" {
		t.Fatalf("Complete stop reason = %q, want end_turn", stopReason)
	}
	body := f.lastBody()
	if body["stream"] != true || body["store"] != false {
		t.Fatalf("Complete wire body stream/store = %v/%v", body["stream"], body["store"])
	}
}

func TestRewriteSIWCResponsesBodyEdgeCases(t *testing.T) {
	raw := []byte(`{
		"model":"gpt-6.3-astra",
		"stream":false,
		"store":true,
		"max_output_tokens":12,
		"temperature":0.5,
		"previous_response_id":"resp_1",
		"input":"hello",
		"tools":[{"type":"function","name":"ping","parameters":{"type":"object"}}]
	}`)
	out, err := rewriteSIWCResponsesBody(raw)
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatal(err)
	}
	if body["store"] != false || body["stream"] != true {
		t.Fatalf("store/stream = %v/%v", body["store"], body["stream"])
	}
	for _, field := range []string{"max_output_tokens", "temperature", "previous_response_id", "tools"} {
		if _, exists := body[field]; exists {
			t.Errorf("field %s survived rewrite", field)
		}
	}
	input, ok := body["input"].([]any)
	if !ok || len(input) != 2 {
		t.Fatalf("input = %#v", body["input"])
	}
	if input[0].(map[string]any)["type"] != "additional_tools" {
		t.Fatalf("first input = %#v", input[0])
	}
	msg := input[1].(map[string]any)
	if msg["role"] != "user" || msg["content"] != "hello" {
		t.Fatalf("string input was not converted: %#v", msg)
	}
}
