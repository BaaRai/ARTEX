package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Autumn-27/artex/chatgptplan"
	"github.com/Autumn-27/artex/db"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/chatgptauth"
)

type fakeChatGPTOAuth struct {
	counter atomic.Int32
	calls   atomic.Int32
	gate    chan struct{}
}

func (f *fakeChatGPTOAuth) Start(o chatgptauth.Options) (string, *chatgptauth.Attempt, error) {
	return fmt.Sprintf("https://example.test/authorize?state=s%d", f.counter.Add(1)), &chatgptauth.Attempt{}, nil
}
func (f *fakeChatGPTOAuth) Complete(ctx context.Context, _ *chatgptauth.Attempt, _ string) (chatgptauth.Result, error) {
	f.calls.Add(1)
	if f.gate != nil {
		<-f.gate
	}
	return chatgptauth.Result{ClientID: "issued", Tokens: chatgptauth.Tokens{AccessToken: "secret", IDToken: "identity-secret"}, Identity: chatgptauth.Identity{Subject: "subject"}}, nil
}
func oauthRequest(target string) *http.Request {
	req := httptest.NewRequest("GET", target, nil)
	req.URL.Scheme = ""
	req.URL.Host = ""
	return req
}
func TestChatGPTOAuthSessionAndCallback(t *testing.T) {
	f := &fakeChatGPTOAuth{}
	m := newChatGPTOAuthManager(f, 2, time.Minute)
	opts := chatgptauth.Options{RedirectURI: "http://127.0.0.1:1234/auth/callback"}
	_, state, err := m.start("session-a", opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"http://127.0.0.1:1234/auth/callback?state=unknown&code=x",
		"http://127.0.0.1:1235/auth/callback?state=" + state + "&code=x",
		"http://127.0.0.1:1234/auth/callback?state=" + state + "&state=" + state + "&code=x",
	} {
		if got := m.callback(context.Background(), oauthRequest(raw)); got != chatGPTOAuthFailed {
			t.Fatalf("bad callback: %s", got)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatal("invalid callback consumed attempt")
	}
	if _, _, err = m.claim("session-b", state); err == nil {
		t.Fatal("cross-session claim succeeded")
	}
	req := oauthRequest("http://127.0.0.1:1234/auth/callback?state=" + url.QueryEscape(state) + "&code=x&scope=openid&iss=https%3A%2F%2Fauth.openai.com")
	if got := m.callback(context.Background(), req); got != chatGPTOAuthComplete {
		t.Fatalf("callback: %s", got)
	}
	if got := m.callback(context.Background(), req); got != chatGPTOAuthFailed {
		t.Fatal("callback replay accepted")
	}
	result, status, err := m.claim("session-a", state)
	if err != nil || status != chatGPTOAuthComplete || result.Tokens.AccessToken != "secret" {
		t.Fatal("claim failed")
	}
	if _, _, err = m.claim("session-a", state); err == nil {
		t.Fatal("claim replay succeeded")
	}
}
func TestChatGPTOAuthBoundsExpiryAndConcurrency(t *testing.T) {
	now := time.Now()
	f := &fakeChatGPTOAuth{gate: make(chan struct{})}
	m := newChatGPTOAuthManager(f, 1, time.Minute)
	m.now = func() time.Time { return now }
	opts := chatgptauth.Options{RedirectURI: "http://127.0.0.1:1234/auth/callback"}
	_, state, err := m.start("a", opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = m.start("a", opts); err == nil {
		t.Fatal("capacity exceeded")
	}
	req := oauthRequest("http://127.0.0.1:1234/auth/callback?state=" + state + "&code=x&scope=openid")
	done := make(chan chatGPTOAuthStatus, 1)
	go func() { done <- m.callback(context.Background(), req) }()
	for f.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	if got := m.callback(context.Background(), req); got != chatGPTOAuthFailed {
		t.Fatal("concurrent callback accepted")
	}
	close(f.gate)
	if <-done != chatGPTOAuthComplete {
		t.Fatal("callback failed")
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := m.claim("a", state); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("claims: %d", wins.Load())
	}
	_, state, err = m.start("a", opts)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if _, _, err = m.claim("a", state); err == nil {
		t.Fatal("expired claim accepted")
	}
	if _, _, err = m.start("a", opts); err != nil {
		t.Fatal("expired entry retained")
	}
}
func TestChatGPTOAuthRejectsBadStart(t *testing.T) {
	m := newChatGPTOAuthManager(&fakeChatGPTOAuth{}, 1, time.Minute)
	for _, redirect := range []string{"http://localhost:1234/auth/callback", "http://127.0.0.1:01234/auth/callback", "http://127.0.0.1:1234/auth/callback?x=y", "https://127.0.0.1:1234/auth/callback"} {
		if _, _, err := m.start("a", chatgptauth.Options{RedirectURI: redirect}); err == nil {
			t.Fatalf("accepted %s", redirect)
		}
	}
	if _, _, err := m.start("a", chatgptauth.Options{RedirectURI: "http://127.0.0.1:1234/auth/callback", ClientID: "id"}); err == nil {
		t.Fatal("accepted unbound reauthorization")
	}
}

type fakeChatGPTStore struct {
	account db.ChatGPTAccount
	tokens  db.ChatGPTTokens
	saves   int
}

func (f *fakeChatGPTStore) ListChatGPTAccounts(context.Context) ([]db.ChatGPTAccount, error) {
	if f.account.ID == 0 {
		return nil, nil
	}
	return []db.ChatGPTAccount{f.account}, nil
}
func (f *fakeChatGPTStore) SaveChatGPTRegistration(_ context.Context, a db.ChatGPTAccount, t db.ChatGPTTokens) (db.ChatGPTAccount, error) {
	f.saves++
	a.ID = 1
	f.account = a
	f.tokens = t
	return a, nil
}
func (f *fakeChatGPTStore) WithChatGPTTokens(_ context.Context, _ int64, fn func(db.ChatGPTAccount, db.ChatGPTTokens) (*db.ChatGPTTokens, error)) error {
	v, e := fn(f.account, f.tokens)
	if e == nil && v != nil {
		f.tokens = *v
	}
	return e
}
func TestChatGPTOAuthRoutes(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeChatGPTStore{}
	fake := &fakeChatGPTOAuth{}
	s := &Server{jwtKey: key, oauthKeyDir: t.TempDir(), oauthStore: store, oauth: newChatGPTOAuthManager(fake, 8, time.Minute)}
	handler := s.Handler()
	call := func(method, path, body, auth, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, strings.NewReader(body))
		req.URL.Scheme = ""
		req.URL.Host = ""
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := call("POST", "/api/chatgpt/connect", `{}`, token, ""); w.Code != 403 {
		t.Fatalf("missing origin: %d", w.Code)
	}
	if w := call("POST", "/api/chatgpt/connect", `{}`, "", "http://127.0.0.1:8787"); w.Code != 401 {
		t.Fatalf("missing auth: %d", w.Code)
	}
	if fake.counter.Load() != 0 {
		t.Fatal("unauthorized initiation")
	}
	w := call("POST", "/api/chatgpt/connect", `{"label":"Account"}`, token, "http://127.0.0.1:8787")
	if w.Code != 200 {
		t.Fatalf("connect: %d %s", w.Code, w.Body.String())
	}
	var connect struct {
		URL     string `json:"authorization_url"`
		Attempt string `json:"attempt_id"`
	}
	if json.Unmarshal(w.Body.Bytes(), &connect) != nil || connect.Attempt == "" {
		t.Fatal("bad connect response")
	}
	parsed, _ := url.Parse(connect.URL)
	state := parsed.Query().Get("state")
	if connect.Attempt == state {
		t.Fatal("state exposed as attempt handle")
	}
	w = call("GET", "/auth/callback?state="+state+"&code=private-code&scope=openid", "", "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "private-code") || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("unsafe callback response")
	}
	claim := `{"attempt_id":"` + connect.Attempt + `"}`
	w = call("POST", "/api/chatgpt/claim", claim, token, "http://127.0.0.1:8787")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"complete"`) || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "subject") {
		t.Fatalf("claim: %d %s", w.Code, w.Body.String())
	}
	if store.saves != 1 || store.tokens.AccessToken != "secret" {
		t.Fatal("did not persist validated result")
	}
	if w = call("POST", "/api/chatgpt/claim", claim, token, "http://127.0.0.1:8787"); w.Code != 404 {
		t.Fatal("claim replay accepted")
	}
	w = call("POST", "/api/chatgpt/connect", `{}`, token, "http://127.0.0.1:8787")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &connect) != nil {
		t.Fatal("second connect failed")
	}
	parsed, _ = url.Parse(connect.URL)
	state = parsed.Query().Get("state")
	cancelBody := `{"attempt_id":"` + connect.Attempt + `"}`
	if w = call("POST", "/api/chatgpt/cancel", cancelBody, token, "http://127.0.0.1:8787"); w.Code != 200 {
		t.Fatal("cancel failed")
	}
	calls := fake.calls.Load()
	call("GET", "/auth/callback?state="+state+"&code=x", "", "", "")
	if fake.calls.Load() != calls {
		t.Fatal("cancelled callback exchanged")
	}
	s.llmCfg.ChatGPTAccountID = 1
	s.llmOn = true
	w = call("POST", "/api/chatgpt/signout", `{"account_id":"1"}`, token, "http://127.0.0.1:8787")
	if w.Code != 200 || store.tokens.AccessToken != "" || s.llmOn {
		t.Fatal("local signout failed or readiness remained active")
	}
}

type fakeChatGPTModels struct {
	token string
	err   error
}

func (f *fakeChatGPTModels) ListModels(_ context.Context, token string) ([]chatgptplan.Model, error) {
	f.token = token
	if f.err != nil {
		return nil, f.err
	}
	return []chatgptplan.Model{{Slug: "model-a", DisplayName: "Model A"}}, nil
}
func TestChatGPTOAuthModelsRoute(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	session, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	store := &fakeChatGPTStore{account: db.ChatGPTAccount{ID: 1}, tokens: db.ChatGPTTokens{AccessToken: "model-secret", Scope: chatgptauth.DirectScope, TokenType: "Bearer", ExpiresAt: &expires}}
	catalog := &fakeChatGPTModels{}
	manager := newChatGPTOAuthManager(nil, 8, time.Minute)
	manager.models = catalog
	server := &Server{jwtKey: key, oauthStore: store, oauth: manager}
	handler := server.Handler()
	get := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://127.0.0.1:8787/api/chatgpt/models"+query, nil)
		req.Header.Set("Authorization", "Bearer "+session)
		req.Header.Set("Origin", "http://127.0.0.1:8787")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	for _, q := range []string{"", "?account_id=-1", "?account_id=1&account_id=2"} {
		if w := get(q); w.Code != 400 {
			t.Fatalf("invalid account accepted: %d", w.Code)
		}
	}
	req := httptest.NewRequest("GET", "http://127.0.0.1:8787/api/chatgpt/accounts", nil)
	req.Header.Set("Authorization", "Bearer "+session)
	req.Header.Set("Origin", "http://127.0.0.1:8787")
	accounts := httptest.NewRecorder()
	handler.ServeHTTP(accounts, req)
	if accounts.Code != 200 || !strings.Contains(accounts.Body.String(), `"connected":true`) || strings.Contains(accounts.Body.String(), "model-secret") {
		t.Fatal("incorrect account status")
	}
	w := get("?account_id=1")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "model-a") || strings.Contains(w.Body.String(), "model-secret") || catalog.token != "model-secret" {
		t.Fatalf("catalog response: %d %s", w.Code, w.Body.String())
	}
	catalog.err = errors.New("model-secret")
	w = get("?account_id=1")
	if w.Code != 502 || strings.Contains(w.Body.String(), "model-secret") {
		t.Fatal("catalog error leaked")
	}
	catalog.err = &chatgptplan.StreamError{HTTPStatus: 403}
	if w = get("?account_id=1"); w.Code != 403 {
		t.Fatalf("provider denial: %d", w.Code)
	}
	store.tokens.AccessToken = ""
	catalog.token = ""
	if w = get("?account_id=1"); w.Code != 403 || catalog.token != "" {
		t.Fatal("unauthorized account reached provider")
	}
}

type scriptedChatGPTAuth struct {
	opts   chan chatgptauth.Options
	result chatgptauth.Result
	err    error
	seq    atomic.Int32
}

func (f *scriptedChatGPTAuth) Start(o chatgptauth.Options) (string, *chatgptauth.Attempt, error) {
	f.opts <- o
	return fmt.Sprintf("https://example.test/?state=script%d", f.seq.Add(1)), &chatgptauth.Attempt{}, nil
}
func (f *scriptedChatGPTAuth) Complete(context.Context, *chatgptauth.Attempt, string) (chatgptauth.Result, error) {
	return f.result, f.err
}

type blockingChatGPTStore struct {
	fakeChatGPTStore
	entered chan struct{}
	release chan struct{}
}

func (f *blockingChatGPTStore) SaveChatGPTRegistration(ctx context.Context, a db.ChatGPTAccount, t db.ChatGPTTokens) (db.ChatGPTAccount, error) {
	close(f.entered)
	<-f.release
	return f.fakeChatGPTStore.SaveChatGPTRegistration(ctx, a, t)
}
func TestChatGPTOAuthDisabledAndCancelDuringSave(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	token, _ := signJWT(key)
	f := &scriptedChatGPTAuth{opts: make(chan chatgptauth.Options, 2), result: chatgptauth.Result{ClientID: "issued", Identity: chatgptauth.Identity{Subject: "validated"}, Tokens: chatgptauth.Tokens{IDToken: "private-id", Scope: "openid"}}, err: chatgptauth.ErrScope}
	store := &blockingChatGPTStore{entered: make(chan struct{}), release: make(chan struct{})}
	srv := &Server{jwtKey: key, oauthKeyDir: t.TempDir(), oauthStore: store, oauth: newChatGPTOAuthManager(f, 4, time.Minute)}
	handler := srv.Handler()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, strings.NewReader(body))
		req.URL.Scheme = ""
		req.URL.Host = ""
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Origin", "http://127.0.0.1:8787")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	w := call("POST", "/api/chatgpt/connect", `{}`)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var info struct {
		URL     string `json:"authorization_url"`
		Attempt string `json:"attempt_id"`
	}
	json.Unmarshal(w.Body.Bytes(), &info)
	<-f.opts
	u, _ := url.Parse(info.URL)
	call("GET", "/auth/callback?state="+u.Query().Get("state")+"&code=x", "")
	body := `{"attempt_id":"` + info.Attempt + `"}`
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- call("POST", "/api/chatgpt/claim", body) }()
	<-store.entered
	w = call("POST", "/api/chatgpt/cancel", body)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "saving") {
		t.Fatal("cancel did not report in-progress claim")
	}
	close(store.release)
	w = <-done
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"plan_disabled"`) || !strings.Contains(w.Body.String(), `"connected":false`) || strings.Contains(w.Body.String(), "private-id") || store.account.Subject != "validated" {
		t.Fatalf("disabled claim: %d %s", w.Code, w.Body.String())
	}
}
func TestChatGPTOAuthRetryIssuedRegistration(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	token, _ := signJWT(key)
	f := &scriptedChatGPTAuth{opts: make(chan chatgptauth.Options, 2), result: chatgptauth.Result{ClientID: "issued"}, err: chatgptauth.ErrToken}
	store := &fakeChatGPTStore{}
	srv := &Server{jwtKey: key, oauthKeyDir: t.TempDir(), oauthStore: store, oauth: newChatGPTOAuthManager(f, 1, time.Minute)}
	handler := srv.Handler()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, strings.NewReader(body))
		req.URL.Scheme = ""
		req.URL.Host = ""
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Origin", "http://127.0.0.1:8787")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	w := call("POST", "/api/chatgpt/connect", `{"label":"Test"}`)
	var info struct {
		URL     string `json:"authorization_url"`
		Attempt string `json:"attempt_id"`
	}
	json.Unmarshal(w.Body.Bytes(), &info)
	<-f.opts
	u, _ := url.Parse(info.URL)
	call("GET", "/auth/callback?state="+u.Query().Get("state")+"&code=x", "")
	body := `{"attempt_id":"` + info.Attempt + `"}`
	w = call("POST", "/api/chatgpt/claim", body)
	if !strings.Contains(w.Body.String(), "retry_available") || store.saves != 0 {
		t.Fatal("issued registration not retained for retry")
	}
	retry := `{"retry_attempt_id":"` + info.Attempt + `"}`
	w = call("POST", "/api/chatgpt/connect", retry)
	if w.Code != 200 {
		t.Fatalf("retry: %d %s", w.Code, w.Body.String())
	}
	opts := <-f.opts
	if opts.ClientID != "issued" || !opts.RetryRegistration || opts.ExpectedSubject != "" {
		t.Fatal("retry not bound to issued registration")
	}
	if w = call("POST", "/api/chatgpt/claim", body); w.Code != 404 {
		t.Fatal("old retry handle still valid")
	}
}

func TestChatGPTOAuthConsentOnlyWhenNeeded(t *testing.T) {
	for _, tc := range []struct {
		name, body, scope string
		want              bool
	}{
		{"new", `{}`, "", false},
		{"existing disabled", `{"account_id":"1"}`, "openid profile", true},
		{"existing direct", `{"account_id":"1"}`, "openid " + chatgptauth.DirectScope, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := []byte("01234567890123456789012345678901")
			token, _ := signJWT(key)
			auth := &scriptedChatGPTAuth{opts: make(chan chatgptauth.Options, 1)}
			store := &fakeChatGPTStore{account: db.ChatGPTAccount{ID: 1, ClientID: "issued", Subject: "validated", Label: "test"}, tokens: db.ChatGPTTokens{Scope: tc.scope}}
			srv := &Server{jwtKey: key, oauthKeyDir: t.TempDir(), oauthStore: store, oauth: newChatGPTOAuthManager(auth, 4, time.Minute)}
			req := httptest.NewRequest("POST", "http://127.0.0.1:8787/api/chatgpt/connect", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Origin", "http://127.0.0.1:8787")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)
			if w.Code != 200 {
				t.Fatalf("connect: %d", w.Code)
			}
			opts := <-auth.opts
			if opts.RequestConsent != tc.want {
				t.Fatalf("RequestConsent=%v, want %v", opts.RequestConsent, tc.want)
			}
		})
	}
}
func TestChatGPTOAuthRejectedCallback(t *testing.T) {
	for _, query := range []string{"&code=x&code=y", "&code=x&unexpected=x", "&code=x&iss=one&iss=two", "", "&code=x&error=denied"} {
		t.Run(query, func(t *testing.T) {
			f := &fakeChatGPTOAuth{}
			m := newChatGPTOAuthManager(f, 2, time.Minute)
			_, state, err := m.start("session", chatgptauth.Options{RedirectURI: "http://127.0.0.1:1234/auth/callback"})
			if err != nil {
				t.Fatal(err)
			}
			r := oauthRequest("http://127.0.0.1:1234/auth/callback?state=" + state + query)
			if got := m.callback(context.Background(), r); got != chatGPTOAuthCallbackRejected {
				t.Fatalf("status %s", got)
			}
			if f.calls.Load() != 0 {
				t.Fatal("rejected callback exchanged")
			}
			if got := m.callback(context.Background(), oauthRequest("http://127.0.0.1:1234/auth/callback?state="+state+"&code=x")); got != chatGPTOAuthFailed {
				t.Fatal("rejected attempt replayed")
			}
			m.mu.Lock()
			status := m.entries[state].status
			m.mu.Unlock()
			if status != chatGPTOAuthCallbackRejected {
				t.Fatal("replay altered status")
			}
		})
	}
}

func TestChatGPTOAuthRejectedCallbackClaimRoute(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	m := newChatGPTOAuthManager(&fakeChatGPTOAuth{}, 2, time.Minute)
	s := &Server{jwtKey: key, oauthKeyDir: t.TempDir(), oauthStore: &fakeChatGPTStore{}, oauth: m}
	h := s.Handler()
	call := func(method, path, body string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, strings.NewReader(body))
		r.URL.Scheme, r.URL.Host = "", ""
		if auth {
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Origin", "http://127.0.0.1:8787")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := call("POST", "/api/chatgpt/connect", "{}", true)
	var start struct {
		URL     string `json:"authorization_url"`
		Attempt string `json:"attempt_id"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &start) != nil {
		t.Fatal("connect failed")
	}
	u, _ := url.Parse(start.URL)
	w = call("GET", "/auth/callback?state="+url.QueryEscape(u.Query().Get("state"))+"&code=x&unexpected=y", "", false)
	if strings.Contains(w.Body.String(), "unexpected") || !strings.Contains(w.Body.String(), "check the sign-in status") {
		t.Fatal("unsafe callback response")
	}
	w = call("POST", "/api/chatgpt/claim", `{"attempt_id":"`+start.Attempt+`"}`, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"callback_rejected"`) {
		t.Fatalf("claim status: %d %s", w.Code, w.Body.String())
	}
}
func TestChatGPTOAuthRejectedCallbackAfterExpiry(t *testing.T) {
	now := time.Now()
	f := &fakeChatGPTOAuth{}
	m := newChatGPTOAuthManager(f, 2, time.Minute)
	m.now = func() time.Time { return now }
	_, state, err := m.start("session", chatgptauth.Options{RedirectURI: "http://127.0.0.1:1234/auth/callback"})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	r := oauthRequest("http://127.0.0.1:1234/auth/callback?state=" + state + "&code=x&unexpected=y")
	if got := m.callback(context.Background(), r); got != chatGPTOAuthFailed {
		t.Fatal("expired callback accepted")
	}
	if len(m.entries) != 0 || f.calls.Load() != 0 {
		t.Fatal("expired attempt retained or exchanged")
	}
}
