package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/chatgptauth"
	"github.com/Autumn-27/artex/chatgptplan"
	"github.com/Autumn-27/artex/db"
)

// chatGPTAuthClient keeps the exchange replaceable in tests. Production uses chatgptauth.Client.
type chatGPTModelsClient interface {
	ListModels(context.Context, string) ([]chatgptplan.Model, error)
}

type chatGPTAuthClient interface {
	Start(chatgptauth.Options) (string, *chatgptauth.Attempt, error)
	Complete(context.Context, *chatgptauth.Attempt, string) (chatgptauth.Result, error)
}

var errChatGPTOAuth = errors.New("authorization attempt unavailable")

type chatGPTOAuthStatus string

const (
	chatGPTOAuthPending          chatGPTOAuthStatus = "pending"
	chatGPTOAuthComplete         chatGPTOAuthStatus = "complete"
	chatGPTOAuthFailed           chatGPTOAuthStatus = "failed"
	chatGPTOAuthCallbackRejected chatGPTOAuthStatus = "callback_rejected"
	chatGPTOAuthPlanDisabled     chatGPTOAuthStatus = "plan_disabled"
	chatGPTOAuthRetry            chatGPTOAuthStatus = "retry_available"
)

type chatGPTOAuthEntry struct {
	session, redirect string
	attempt           *chatgptauth.Attempt
	expires           time.Time
	status            chatGPTOAuthStatus
	running           bool
	saving            bool
	retrying          bool
	result            chatgptauth.Result
	handle            string
	account           db.ChatGPTAccount
	completedAt       time.Time
	cancel            context.CancelFunc
}

// chatGPTOAuthManager is process-local. The caller must authenticate sessions,
// expose the callback only on host loopback, and securely persist successful claims.
type chatGPTOAuthManager struct {
	mu        sync.Mutex
	lifecycle sync.Mutex
	client    chatGPTAuthClient
	models    chatGPTModelsClient
	revoke    func(context.Context, string, string) bool
	entries   map[string]*chatGPTOAuthEntry
	max       int
	ttl       time.Duration
	now       func() time.Time
}

func newChatGPTOAuthManager(client chatGPTAuthClient, max int, ttl time.Duration) *chatGPTOAuthManager {
	if client == nil {
		client = chatgptauth.NewClient(chatgptauth.Config{})
	}
	if max <= 0 {
		max = 128
	}
	if ttl <= 0 || ttl > 10*time.Minute {
		ttl = 10 * time.Minute
	}
	return &chatGPTOAuthManager{client: client, entries: make(map[string]*chatGPTOAuthEntry), max: max, ttl: ttl, now: time.Now}
}

func validChatGPTRedirect(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "/auth/callback" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	p, err := strconv.Atoi(u.Port())
	return err == nil && p > 0 && p <= 65535 && u.Host == "127.0.0.1:"+strconv.Itoa(p)
}
func (m *chatGPTOAuthManager) prune(now time.Time) {
	for state, e := range m.entries {
		if !e.saving && !e.retrying && !now.Before(e.expires) {
			if e.cancel != nil {
				e.cancel()
			}
			delete(m.entries, state)
		}
	}
}

// start requires a verified, stable session fingerprint and trusted account data.
// The returned URL is secret-bearing; callers must not log it or persist it in browser storage.
func (m *chatGPTOAuthManager) start(session string, opts chatgptauth.Options) (authorizationURL, state string, err error) {
	if strings.TrimSpace(session) == "" || !validChatGPTRedirect(opts.RedirectURI) || (opts.ClientID == "" && opts.ExpectedSubject != "") || (opts.ClientID != "" && opts.ExpectedSubject == "" && !opts.RetryRegistration) {
		return "", "", errChatGPTOAuth
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(m.now())
	if len(m.entries) >= m.max {
		reserved := false
		if opts.RetryRegistration {
			for _, entry := range m.entries {
				if entry.retrying && entry.session == session {
					reserved = true
					break
				}
			}
		}
		if !reserved || len(m.entries) >= 2*m.max {
			return "", "", errChatGPTOAuth
		}
	}
	authorizationURL, attempt, e := m.client.Start(opts)
	if e != nil || attempt == nil {
		return "", "", errChatGPTOAuth
	}
	u, e := url.Parse(authorizationURL)
	if e != nil {
		return "", "", errChatGPTOAuth
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil || len(q["state"]) != 1 || q.Get("state") == "" {
		return "", "", errChatGPTOAuth
	}
	state = q.Get("state")
	if _, exists := m.entries[state]; exists {
		return "", "", errChatGPTOAuth
	}
	m.entries[state] = &chatGPTOAuthEntry{session: session, redirect: opts.RedirectURI, attempt: attempt, expires: m.now().Add(m.ttl), status: chatGPTOAuthPending}
	return authorizationURL, state, nil
}

// callback requires the caller to enforce loopback publication; Host validation
// alone does not establish it, including when ARTEX runs in a container.
// It returns no provider error, callback parameters, credentials, or secrets.
func (m *chatGPTOAuthManager) callback(ctx context.Context, r *http.Request) chatGPTOAuthStatus {
	if r == nil || r.Method != http.MethodGet || r.TLS != nil || r.URL == nil || r.URL.IsAbs() || r.URL.Host != "" || r.URL.User != nil || r.URL.Path != "/auth/callback" || r.URL.RawPath != "" || r.URL.Fragment != "" {
		return chatGPTOAuthFailed
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return chatGPTOAuthFailed
	}
	// Only an unambiguous state at the expected redirect can identify an
	// attempt. Never let malformed or replayed callbacks alter another attempt.
	if len(q["state"]) != 1 || q.Get("state") == "" {
		return chatGPTOAuthFailed
	}
	state := q.Get("state")
	m.mu.Lock()
	m.prune(m.now())
	e := m.entries[state]
	if e == nil || e.running || e.status != chatGPTOAuthPending || "http://"+r.Host+"/auth/callback" != e.redirect {
		m.mu.Unlock()
		return chatGPTOAuthFailed
	}
	valid := (q.Get("code") == "") != (q.Get("error") == "")
	for k, values := range q {
		if len(values) != 1 || (k != "state" && k != "code" && k != "client_id" && k != "error" && k != "error_description" && k != "error_uri" && k != "scope" && k != "iss") {
			valid = false
		}
	}
	if !valid {
		e.attempt = nil
		e.status = chatGPTOAuthCallbackRejected
		m.mu.Unlock()
		return chatGPTOAuthCallbackRejected
	}
	e.running = true
	exchangeCtx, cancel := context.WithCancel(ctx)
	e.cancel = cancel
	m.mu.Unlock()
	result, completeErr := m.client.Complete(exchangeCtx, e.attempt, e.redirect+"?"+r.URL.RawQuery)
	cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	// Expiration or replacement while the exchange was in flight discards the result.
	if m.entries[state] != e || !m.now().Before(e.expires) {
		if m.entries[state] == e {
			delete(m.entries, state)
		}
		return chatGPTOAuthFailed
	}
	e.attempt = nil
	e.cancel = nil
	e.running = false
	if completeErr != nil {
		if errors.Is(completeErr, chatgptauth.ErrScope) && result.Identity.Subject != "" && result.Tokens.IDToken != "" && !chatGPTScopeGranted(result.Tokens.Scope) {
			e.result = result
			e.completedAt = m.now()
			e.status = chatGPTOAuthPlanDisabled
		} else if e.account.ID == 0 && result.ClientID != "" {
			e.result = chatgptauth.Result{ClientID: result.ClientID}
			e.status = chatGPTOAuthRetry
		} else {
			e.status = chatGPTOAuthFailed
		}
		return e.status
	}
	e.result = result
	e.completedAt = m.now()
	e.status = chatGPTOAuthComplete
	return e.status
}

// claim consumes the result atomically only for the authenticated initiating session.
// Neither the result nor its tokens should be serialized into a browser response.
func (m *chatGPTOAuthManager) claim(session, state string) (chatgptauth.Result, chatGPTOAuthStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(m.now())
	e := m.entries[state]
	if session == "" || e == nil || subtle.ConstantTimeCompare([]byte(session), []byte(e.session)) != 1 {
		return chatgptauth.Result{}, chatGPTOAuthFailed, errChatGPTOAuth
	}
	if e.status == chatGPTOAuthPending {
		return chatgptauth.Result{}, chatGPTOAuthPending, nil
	}
	delete(m.entries, state)
	if e.status != chatGPTOAuthComplete {
		return chatgptauth.Result{}, chatGPTOAuthFailed, errChatGPTOAuth
	}
	return e.result, chatGPTOAuthComplete, nil
}

// The deployment must publish this port on the host's loopback interface only.
func chatGPTCallbackURI() string {
	port := os.Getenv("ARTEX_CHATGPT_CALLBACK_PORT")
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		port = "8787"
	}
	return "http://127.0.0.1:" + port + "/auth/callback"
}

func chatGPTCallbackHost() string {
	return strings.TrimSuffix(strings.TrimPrefix(chatGPTCallbackURI(), "http://"), "/auth/callback")
}

type chatGPTOAuthStore interface {
	ListChatGPTAccounts(context.Context) ([]db.ChatGPTAccount, error)
	WithChatGPTTokens(context.Context, int64, func(db.ChatGPTAccount, db.ChatGPTTokens) (*db.ChatGPTTokens, error)) error
	SaveChatGPTRegistration(context.Context, db.ChatGPTAccount, db.ChatGPTTokens) (db.ChatGPTAccount, error)
}

func (s *Server) chatGPTManager() *chatGPTOAuthManager {
	s.oauthOnce.Do(func() {
		if s.oauth == nil {
			s.oauth = newChatGPTOAuthManager(nil, 128, 10*time.Minute)
		}
	})
	return s.oauth
}
func (s *Server) chatGPTStore() chatGPTOAuthStore {
	if s.oauthStore != nil {
		return s.oauthStore
	}
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg
}
func chatGPTResponseHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

// The API only accepts a local browser console and a verified session. The
// deployment is responsible for keeping the published port on host loopback.
func (s *Server) chatGPTSession(w http.ResponseWriter, r *http.Request) string {
	chatGPTResponseHeaders(w)
	if r.TLS != nil || r.Host != chatGPTCallbackHost() || !sameOrigin(r) || (!strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") && !cookieAuthenticated(r)) || !s.sessionOK(extractToken(r)) {
		writeErr(w, http.StatusForbidden, "local authenticated session required")
		return ""
	}
	token := extractToken(r)
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type chatGPTPublicAccount struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Email     string `json:"email,omitempty"`
	Version   int64  `json:"version"`
	Connected bool   `json:"connected"`
}

func publicChatGPTAccount(a db.ChatGPTAccount, connected bool) chatGPTPublicAccount {
	return chatGPTPublicAccount{strconv.FormatInt(a.ID, 10), a.Label, a.Email, a.Version, connected}
}
func chatGPTScopeGranted(value string) bool {
	for _, scope := range strings.Fields(value) {
		if scope == chatgptauth.DirectScope {
			return true
		}
	}
	return false
}
func chatGPTTokensConnected(t db.ChatGPTTokens, now time.Time) bool {
	return chatGPTScopeGranted(t.Scope) && strings.EqualFold(t.TokenType, "Bearer") && t.AccessToken != "" && t.ExpiresAt != nil && (t.ExpiresAt.After(now) || t.RefreshToken != "")
}
func (s *Server) chatGPTAccounts(w http.ResponseWriter, r *http.Request) {
	if s.chatGPTSession(w, r) == "" {
		return
	}
	store := s.chatGPTStore()
	if store == nil {
		writeErr(w, 503, "account storage unavailable")
		return
	}
	accounts, err := store.ListChatGPTAccounts(r.Context())
	if err != nil {
		writeErr(w, 503, "account storage unavailable")
		return
	}
	out := make([]chatGPTPublicAccount, 0, len(accounts))
	for _, a := range accounts {
		connected := false
		err = store.WithChatGPTTokens(r.Context(), a.ID, func(_ db.ChatGPTAccount, t db.ChatGPTTokens) (*db.ChatGPTTokens, error) {
			connected = chatGPTTokensConnected(t, time.Now())
			return nil, nil
		})
		if err != nil {
			writeErr(w, 503, "account storage unavailable")
			return
		}
		out = append(out, publicChatGPTAccount(a, connected))
	}
	writeJSON(w, 200, map[string]any{"accounts": out})
}
func (s *Server) chatGPTModels(w http.ResponseWriter, r *http.Request) {
	if s.chatGPTSession(w, r) == "" {
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["account_id"]) != 1 {
		writeErr(w, 400, "invalid account")
		return
	}
	accountID, err := strconv.ParseInt(q.Get("account_id"), 10, 64)
	if err != nil || accountID <= 0 {
		writeErr(w, 400, "invalid account")
		return
	}
	store := s.chatGPTStore()
	if store == nil {
		writeErr(w, 503, "account storage unavailable")
		return
	}
	ctx, done, err := s.chatGPTRequests.begin(r.Context(), accountID)
	if err != nil {
		writeErr(w, 403, "account authorization unavailable; reconnect the account")
		return
	}
	defer done()
	token, err := chatGPTAccessToken(ctx, store, chatgptauth.NewClient(chatgptauth.Config{}), accountID, time.Now())
	if err != nil {
		writeErr(w, 403, "account authorization unavailable; reconnect the account")
		return
	}
	var client chatGPTModelsClient = chatgptplan.Client{}
	if override := s.chatGPTManager().models; override != nil {
		client = override
	}
	models, err := client.ListModels(ctx, token)
	if err != nil {
		var remote *chatgptplan.StreamError
		if errors.As(err, &remote) && (remote.HTTPStatus == 401 || remote.HTTPStatus == 403) {
			writeErr(w, 403, "account is not authorized to list models")
			return
		}
		writeErr(w, 502, "model catalog unavailable")
		return
	}
	if models == nil {
		models = []chatgptplan.Model{}
	}
	writeJSON(w, 200, map[string]any{"models": models, "available": true})
}

func (s *Server) chatGPTConnect(w http.ResponseWriter, r *http.Request) {
	session := s.chatGPTSession(w, r)
	if session == "" {
		return
	}
	store := s.chatGPTStore()
	if store == nil {
		writeErr(w, 503, "account storage unavailable")
		return
	}
	var input struct {
		AccountID      string `json:"account_id"`
		RetryAttemptID string `json:"retry_attempt_id"`
		Label          string `json:"label"`
	}
	if err := decode(w, r, &input); err != nil {
		return
	}
	label := strings.TrimSpace(input.Label)
	accountID := int64(0)
	if input.AccountID != "" {
		var parseErr error
		accountID, parseErr = strconv.ParseInt(input.AccountID, 10, 64)
		if parseErr != nil || accountID <= 0 {
			writeErr(w, 400, "invalid account")
			return
		}
	}
	if len(label) > 120 {
		writeErr(w, 400, "invalid account")
		return
	}
	a := db.ChatGPTAccount{Label: label}
	requestConsent := false
	m := s.chatGPTManager()
	var retryState string
	var retryEntry *chatGPTOAuthEntry
	if input.RetryAttemptID != "" {
		if accountID != 0 || label != "" {
			writeErr(w, 400, "invalid retry")
			return
		}
		m.mu.Lock()
		m.prune(m.now())
		retryState, retryEntry = m.findHandle(session, input.RetryAttemptID)
		if retryEntry == nil || retryEntry.status != chatGPTOAuthRetry || retryEntry.retrying || retryEntry.saving {
			m.mu.Unlock()
			writeErr(w, 404, "authorization unavailable")
			return
		}
		retryEntry.retrying = true
		a = retryEntry.account
		a.ClientID = retryEntry.result.ClientID
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			if m.entries[retryState] == retryEntry {
				retryEntry.retrying = false
			}
			m.mu.Unlock()
		}()
	}
	if accountID != 0 {
		accounts, err := store.ListChatGPTAccounts(r.Context())
		if err != nil {
			writeErr(w, 503, "account storage unavailable")
			return
		}
		found := false
		for _, candidate := range accounts {
			if candidate.ID == accountID {
				a = candidate
				found = true
				break
			}
		}
		if !found {
			writeErr(w, 404, "account unavailable")
			return
		}
		if err := store.WithChatGPTTokens(r.Context(), a.ID, func(_ db.ChatGPTAccount, t db.ChatGPTTokens) (*db.ChatGPTTokens, error) {
			requestConsent = !chatGPTScopeGranted(t.Scope)
			return nil, nil
		}); err != nil {
			writeErr(w, 503, "account storage unavailable")
			return
		}
	} else if label == "" && retryEntry == nil {
		a.Label = "ChatGPT"
	}
	host, err := db.ChatGPTHostID(s.oauthKeyDir)
	if err != nil {
		writeErr(w, 503, "host identity unavailable")
		return
	}
	var b [32]byte
	if _, err = rand.Read(b[:]); err != nil {
		writeErr(w, 503, "authorization unavailable")
		return
	}
	handle := base64.RawURLEncoding.EncodeToString(b[:])
	authURL, state, err := m.start(session, chatgptauth.Options{HostID: host, AgentName: "ARTEX", RedirectURI: chatGPTCallbackURI(), ClientID: a.ClientID, ExpectedSubject: a.Subject, RetryRegistration: retryEntry != nil, RequestConsent: requestConsent})
	if err != nil {
		writeErr(w, 503, "authorization unavailable")
		return
	}
	m.mu.Lock()
	if retryEntry != nil && (m.entries[retryState] != retryEntry || !m.now().Before(retryEntry.expires)) {
		delete(m.entries, state)
		if m.entries[retryState] == retryEntry {
			delete(m.entries, retryState)
		}
		m.mu.Unlock()
		writeErr(w, 404, "authorization unavailable")
		return
	}
	if e := m.entries[state]; e != nil {
		e.handle = handle
		e.account = a
	}
	if retryEntry != nil {
		delete(m.entries, retryState)
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"authorization_url": authURL, "attempt_id": handle})
}
func (s *Server) chatGPTCallback(w http.ResponseWriter, r *http.Request) {
	chatGPTResponseHeaders(w)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	// Always return the same body, including for invalid or failed attempts.
	if r.Host == chatGPTCallbackHost() {
		s.chatGPTManager().callback(r.Context(), r)
	}
	fmt.Fprint(w, "Return to ARTEX to check the sign-in status.")
}
func (m *chatGPTOAuthManager) findHandle(session, handle string) (string, *chatGPTOAuthEntry) {
	for state, e := range m.entries {
		if e.handle != "" && subtle.ConstantTimeCompare([]byte(handle), []byte(e.handle)) == 1 && subtle.ConstantTimeCompare([]byte(session), []byte(e.session)) == 1 {
			return state, e
		}
	}
	return "", nil
}
func (s *Server) chatGPTClaim(w http.ResponseWriter, r *http.Request) {
	session := s.chatGPTSession(w, r)
	if session == "" {
		return
	}
	var input struct {
		AttemptID string `json:"attempt_id"`
	}
	if err := decode(w, r, &input); err != nil {
		return
	}
	m := s.chatGPTManager()
	m.mu.Lock()
	m.prune(m.now())
	state, e := m.findHandle(session, input.AttemptID)
	if e == nil {
		m.mu.Unlock()
		writeErr(w, 404, "authorization unavailable")
		return
	}
	if e.saving || e.retrying {
		m.mu.Unlock()
		writeJSON(w, 409, map[string]any{"status": "saving"})
		return
	}
	if e.status == chatGPTOAuthRetry {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"status": "retry_available"})
		return
	}
	if e.status == chatGPTOAuthPending {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"status": "pending"})
		return
	}
	result, account, status, completedAt := e.result, e.account, e.status, e.completedAt
	if status != chatGPTOAuthComplete && status != chatGPTOAuthPlanDisabled {
		delete(m.entries, state)
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"status": status})
		return
	}
	e.saving = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		if m.entries[state] == e {
			delete(m.entries, state)
		}
		m.mu.Unlock()
	}()
	// The auth client verified signature, nonce, audience, scope and existing subject.
	if result.ClientID == "" || result.Identity.Subject == "" || (status == chatGPTOAuthComplete && result.Tokens.AccessToken == "") || result.Tokens.IDToken == "" || (account.ID != 0 && (result.ClientID != account.ClientID || result.Identity.Subject != account.Subject)) {
		writeErr(w, 400, "authorization failed")
		return
	}
	account.ClientID = result.ClientID
	account.Subject = result.Identity.Subject
	account.Email = result.Identity.Email
	tokens := db.ChatGPTTokens{AccessToken: result.Tokens.AccessToken, RefreshToken: result.Tokens.RefreshToken, IDToken: result.Tokens.IDToken, Scope: result.Tokens.Scope, TokenType: result.Tokens.TokenType}
	if result.Tokens.ExpiresIn > 0 && result.Tokens.ExpiresIn <= int64((365*24*time.Hour)/time.Second) {
		expiry := completedAt.Add(time.Duration(result.Tokens.ExpiresIn) * time.Second)
		tokens.ExpiresAt = &expiry
	}
	store := s.chatGPTStore()
	if store == nil {
		writeErr(w, 503, "account storage unavailable")
		return
	}
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	saved, err := store.SaveChatGPTRegistration(r.Context(), account, tokens)
	if err != nil {
		writeErr(w, 409, "account could not be saved; please reconnect")
		return
	}
	if status == chatGPTOAuthComplete {
		s.chatGPTRequests.reopen(saved.ID)
	}
	s.chatGPTAccountChanged(saved.ID, status == chatGPTOAuthComplete)
	writeJSON(w, 200, map[string]any{"status": status, "account": publicChatGPTAccount(saved, chatGPTTokensConnected(tokens, time.Now()))})
}
func (s *Server) chatGPTCancel(w http.ResponseWriter, r *http.Request) {
	session := s.chatGPTSession(w, r)
	if session == "" {
		return
	}
	var input struct {
		AttemptID string `json:"attempt_id"`
	}
	if err := decode(w, r, &input); err != nil {
		return
	}
	m := s.chatGPTManager()
	m.mu.Lock()
	m.prune(m.now())
	state, e := m.findHandle(session, input.AttemptID)
	if e != nil && (e.saving || e.retrying) {
		m.mu.Unlock()
		writeJSON(w, 409, map[string]any{"status": "saving"})
		return
	}
	if e != nil {
		if e.cancel != nil {
			e.cancel()
		}
		delete(m.entries, state)
	}
	m.mu.Unlock()
	if e == nil {
		writeErr(w, 404, "authorization unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"status": "cancelled"})
}

// Signout removes credentials under the storage lock and invalidates in-flight
// reauthorization through the registration version increment.
func (s *Server) chatGPTSignout(w http.ResponseWriter, r *http.Request) {
	if s.chatGPTSession(w, r) == "" {
		return
	}
	var input struct {
		AccountID string `json:"account_id"`
	}
	if err := decode(w, r, &input); err != nil {
		return
	}
	accountID, parseErr := strconv.ParseInt(input.AccountID, 10, 64)
	if parseErr != nil || accountID <= 0 {
		writeErr(w, 400, "invalid account")
		return
	}
	store := s.chatGPTStore()
	if store == nil {
		writeErr(w, 503, "account storage unavailable")
		return
	}
	m := s.chatGPTManager()
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	if err := s.chatGPTRequests.closeAndWait(r.Context(), accountID); err != nil {
		writeErr(w, 503, "could not stop account requests")
		return
	}
	remoteConfirmed := false
	if err := store.WithChatGPTTokens(r.Context(), accountID, func(a db.ChatGPTAccount, tokens db.ChatGPTTokens) (*db.ChatGPTTokens, error) {
		revoke := revokeChatGPTSession
		if m.revoke != nil {
			revoke = m.revoke
		}
		remoteConfirmed = revoke(r.Context(), a.ClientID, tokens.RefreshToken)
		return &db.ChatGPTTokens{}, nil
	}); err != nil {
		writeErr(w, 503, "account credential clearing failed")
		return
	}
	s.chatGPTAccountChanged(accountID, false)
	writeJSON(w, 200, map[string]any{"status": "signed_out", "remote_revocation_confirmed": remoteConfirmed})
}

// Revoke only against an HTTPS endpoint on the trusted issuer; redirects and
// response bodies are never logged.
func revokeChatGPTSession(parent context.Context, clientID, refresh string) bool {
	if refresh == "" {
		return true
	}
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, chatgptauth.Issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var discovery struct {
		Issuer             string `json:"issuer"`
		RevocationEndpoint string `json:"revocation_endpoint"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&discovery) != nil || discovery.Issuer != chatgptauth.Issuer {
		return false
	}
	u, err := url.Parse(discovery.RevocationEndpoint)
	if err != nil || u.Scheme != "https" || u.Host != "auth.openai.com" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return false
	}
	form := url.Values{"token": {refresh}, "token_type_hint": {"refresh_token"}, "client_id": {clientID}}
	for i := 0; i < 3; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(time.Duration(i) * 200 * time.Millisecond):
			}
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := client.Do(req)
		if err != nil {
			continue
		}
		response.Body.Close()
		if response.StatusCode == http.StatusOK {
			return true
		}
		if response.StatusCode < 500 {
			return false
		}
	}
	return false
}

// Drop cached agents/providers after a credential change. If the live global
// configuration uses this account, remove it before attempting a reconnect so
// readiness cannot continue reporting a signed-out profile as usable.
func (s *Server) chatGPTAccountChanged(accountID int64, connected bool) {
	s.invalidateProfileAgents()
	s.cfgMu.Lock()
	if s.llmCfg.ChatGPTAccountID == accountID {
		s.llmOn = false
		s.llmProv = nil
		s.llmDirect = nil
		s.chatAgent = nil
		s.llmHealthProfileID = 0
	}
	s.cfgMu.Unlock()
	if !connected || s.m == nil || s.m.pg == nil {
		return
	}
	active, err := s.m.pg.ActiveProfile()
	if err == nil && active != nil && active.ChatGPTAccountID != nil && *active.ChatGPTAccountID == accountID {
		s.reapplyActiveProfile()
	}
}
