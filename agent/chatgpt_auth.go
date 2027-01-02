package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ChatGPT subscription support.
//
// ARTEX uses the same ChatGPT OAuth login as the Codex CLI/ChatGPT desktop app:
// ~/.codex/auth.json (or $CODEX_HOME/auth.json / $ARTEX_CHATGPT_AUTH_FILE).
// The access token authenticates against the ChatGPT Codex Responses endpoint
// (https://chatgpt.com/backend-api/codex) with the chatgpt-account-id header.
// No OpenAI API key is involved. Tokens are refreshed with the stored refresh
// token and the rotated credentials are written back to the shared auth file.
// errChatGPTNotSignedIn categorizes missing or unusable shared logins without
// exposing raw filesystem errors to the UI.
var errChatGPTNotSignedIn = errors.New("ChatGPT is not signed in")

const (
	// DefaultChatGPTBaseURL is the ChatGPT Codex Responses API base. The
	// provider appends /responses.
	DefaultChatGPTBaseURL = "https://chatgpt.com/backend-api/codex"
	// DefaultChatGPTFedRAMPBaseURL is the FedRAMP edge used for accounts whose
	// tokens carry chatgpt_account_is_fedramp.
	DefaultChatGPTFedRAMPBaseURL = "https://gov.chatgpt.com/backend-api/codex"

	// ChatGPTAuthFileEnv overrides the shared Codex auth.json path.
	ChatGPTAuthFileEnv = "ARTEX_CHATGPT_AUTH_FILE"

	chatGPTIssuer          = "https://auth.openai.com"
	chatGPTOAuthClientID   = "app_EMoamEEZ73f0CkXaXp7hrann"
	chatGPTRefreshURL      = "https://auth.openai.com/oauth/token"
	chatGPTOriginator      = "codex_cli_rs"
	chatGPTUserAgent       = "codex_cli_rs/0.180.0"
	chatGPTClientVersion   = "0.180.0"
	chatGPTRefreshWindow   = 5 * time.Minute
	chatGPTRefreshInterval = 8 * 24 * time.Hour
	chatGPTRefreshTimeout  = 45 * time.Second
	chatGPTDeviceExpiry    = 15 * time.Minute
	chatGPTMaxAuthBody     = 64 << 10
)

// ChatGPTAuthStatus describes the shared Codex/ChatGPT login without exposing
// token material. It is returned by GET /api/llm/chatgpt/status.
type ChatGPTAuthStatus struct {
	LoggedIn    bool       `json:"logged_in"`
	Email       string     `json:"email,omitempty"`
	PlanType    string     `json:"plan_type,omitempty"`
	AuthFile    string     `json:"auth_file,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastRefresh *time.Time `json:"last_refresh,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// ChatGPTAuthPath returns the auth.json path shared with the Codex CLI.
// Precedence: ARTEX_CHATGPT_AUTH_FILE, CODEX_HOME/auth.json, ~/.codex/auth.json.
func ChatGPTAuthPath() string {
	if p := strings.TrimSpace(os.Getenv(ChatGPTAuthFileEnv)); p != "" {
		return p
	}
	if dir := strings.TrimSpace(os.Getenv("CODEX_HOME")); dir != "" {
		return filepath.Join(dir, "auth.json")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".codex", "auth.json")
	}
	return filepath.Join(".codex", "auth.json")
}

// ChatGPTAuthStatusNow reports the current shared ChatGPT login state.
func ChatGPTAuthStatusNow() ChatGPTAuthStatus {
	return ChatGPTAuthStatusAt(ChatGPTAuthPath())
}

// ChatGPTAuthStatusAt reports the ChatGPT login state in one auth.json.
func ChatGPTAuthStatusAt(path string) ChatGPTAuthStatus {
	if strings.TrimSpace(path) == "" {
		path = ChatGPTAuthPath()
	}
	st := ChatGPTAuthStatus{AuthFile: path}
	snap, err := readChatGPTAuthFile(path)
	if err != nil {
		if !errors.Is(err, errChatGPTNotSignedIn) {
			st.Error = err.Error()
		}
		return st
	}
	if !snap.usable(time.Now()) {
		st.Error = "ChatGPT access token expired and no refresh token is available; sign in again"
		return st
	}
	st.LoggedIn = true
	st.Email = snap.email
	st.PlanType = snap.planType
	if !snap.expiresAt.IsZero() {
		t := snap.expiresAt
		st.ExpiresAt = &t
	}
	if !snap.lastRefresh.IsZero() {
		t := snap.lastRefresh
		st.LastRefresh = &t
	}
	return st
}

// ChatGPTAuthAvailable reports whether a usable shared ChatGPT login exists.
// An expired access token with a refresh token is usable: the provider refreshes
// it before the request.
func ChatGPTAuthAvailable() bool {
	snap, err := readChatGPTAuthFile(ChatGPTAuthPath())
	return err == nil && snap.usable(time.Now())
}

// IsChatGPTBaseURL reports whether raw is one of the first-party ChatGPT Codex
// endpoints. ChatGPT subscription tokens are only sent to these hosts.
func IsChatGPTBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	if p := u.Port(); p != "" && p != "443" {
		return false
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	allowed := host == "chatgpt.com" || host == "chat.openai.com" || host == "chatgpt-staging.com" || host == "gov.chatgpt.com" ||
		strings.HasSuffix(host, ".chatgpt.com") || strings.HasSuffix(host, ".chatgpt-staging.com")
	if !allowed {
		return false
	}
	return strings.TrimRight(u.Path, "/") == "/backend-api/codex"
}

// normalizeChatGPTBaseURL strips a pasted /responses suffix and trailing slash.
func normalizeChatGPTBaseURL(raw string) string {
	b := strings.TrimSpace(raw)
	if b == "" {
		return DefaultChatGPTBaseURL
	}
	b = strings.TrimRight(b, "/ ")
	b = strings.TrimSuffix(b, "/responses")
	b = strings.TrimRight(b, "/ ")
	if b == "" {
		return DefaultChatGPTBaseURL
	}
	return b
}

// ChatGPTModelsURL returns the model catalog URL for the ChatGPT Codex backend.
func ChatGPTModelsURL(baseURL string) string {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultChatGPTBaseURL
	}
	return strings.TrimRight(normalizeChatGPTBaseURL(baseURL), "/") + "/models?client_version=" + url.QueryEscape(chatGPTClientVersion)
}

type chatGPTTokens struct {
	IDToken      string
	AccessToken  string
	RefreshToken string
	AccountID    string
}

type chatGPTAuthSnapshot struct {
	tokens      chatGPTTokens
	accountID   string
	email       string
	planType    string
	fedramp     bool
	expiresAt   time.Time
	lastRefresh time.Time
}

func (s *chatGPTAuthSnapshot) usable(now time.Time) bool {
	if s == nil || s.tokens.AccessToken == "" || s.accountID == "" {
		return false
	}
	if s.tokens.RefreshToken != "" {
		return true
	}
	return s.expiresAt.IsZero() || now.Before(s.expiresAt)
}

type chatGPTTokenClaims struct {
	email     string
	planType  string
	accountID string
	userID    string
	fedramp   bool
	expiresAt time.Time
}

func parseChatGPTJWTPayload(token string) (chatGPTTokenClaims, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] == "" {
		return chatGPTTokenClaims{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil || len(payload) > 1<<20 {
		return chatGPTTokenClaims{}, false
	}
	var raw struct {
		Email string `json:"email"`
		Exp   int64  `json:"exp"`
		// Some tokens put the email in the profile claim instead.
		Profile struct {
			Email string `json:"email"`
		} `json:"https://api.openai.com/profile"`
		Auth struct {
			ChatGPTAccountID        string          `json:"chatgpt_account_id"`
			ChatGPTPlanType         json.RawMessage `json:"chatgpt_plan_type"`
			ChatGPTUserID           string          `json:"chatgpt_user_id"`
			ChatGPTAccountIsFedRAMP bool            `json:"chatgpt_account_is_fedramp"`
			ChatGPTAccountUserID    string          `json:"chatgpt_account_user_id"`
			ChatGPTComputeResidency string          `json:"chatgpt_compute_residency"`
		} `json:"https://api.openai.com/auth"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return chatGPTTokenClaims{}, false
	}
	out := chatGPTTokenClaims{
		email:     strings.TrimSpace(raw.Email),
		accountID: strings.TrimSpace(raw.Auth.ChatGPTAccountID),
		userID:    strings.TrimSpace(raw.Auth.ChatGPTUserID),
		fedramp:   raw.Auth.ChatGPTAccountIsFedRAMP,
	}
	if out.email == "" {
		out.email = strings.TrimSpace(raw.Profile.Email)
	}
	if len(raw.Auth.ChatGPTPlanType) > 0 {
		var plan string
		if json.Unmarshal(raw.Auth.ChatGPTPlanType, &plan) == nil {
			out.planType = strings.TrimSpace(plan)
		}
	}
	if raw.Exp > 0 {
		out.expiresAt = time.Unix(raw.Exp, 0).UTC()
	}
	return out, true
}

func accountIDFromTokens(idToken, accessToken string) string {
	if c, ok := parseChatGPTJWTPayload(idToken); ok && c.accountID != "" {
		return c.accountID
	}
	if c, ok := parseChatGPTJWTPayload(accessToken); ok {
		return c.accountID
	}
	return ""
}

func rawJSONString(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func readChatGPTAuthFile(path string) (*chatGPTAuthSnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s not found; sign in with ChatGPT or run `codex login`", errChatGPTNotSignedIn, path)
		}
		return nil, fmt.Errorf("read ChatGPT auth file: %w", err)
	}
	var doc struct {
		AuthMode    string          `json:"auth_mode"`
		Tokens      json.RawMessage `json:"tokens"`
		LastRefresh string          `json:"last_refresh"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("ChatGPT auth file is not valid JSON")
	}
	if doc.AuthMode != "" && !strings.EqualFold(doc.AuthMode, "chatgpt") && !strings.EqualFold(doc.AuthMode, "chatgptAuthTokens") {
		return nil, fmt.Errorf("%w: %s uses %q auth", errChatGPTNotSignedIn, path, doc.AuthMode)
	}
	if len(doc.Tokens) == 0 || bytes.Equal(bytes.TrimSpace(doc.Tokens), []byte("null")) {
		return nil, fmt.Errorf("%w: %s has no ChatGPT tokens; sign in with ChatGPT or run `codex login`", errChatGPTNotSignedIn, path)
	}
	var tokens struct {
		IDToken      json.RawMessage `json:"id_token"`
		AccessToken  json.RawMessage `json:"access_token"`
		RefreshToken json.RawMessage `json:"refresh_token"`
		AccountID    json.RawMessage `json:"account_id"`
	}
	if err := json.Unmarshal(doc.Tokens, &tokens); err != nil {
		return nil, errors.New("ChatGPT auth file has unreadable tokens")
	}
	snap := &chatGPTAuthSnapshot{
		tokens: chatGPTTokens{
			IDToken:      rawJSONString(tokens.IDToken),
			AccessToken:  rawJSONString(tokens.AccessToken),
			RefreshToken: rawJSONString(tokens.RefreshToken),
			AccountID:    rawJSONString(tokens.AccountID),
		},
	}
	if snap.tokens.AccessToken == "" {
		return nil, fmt.Errorf("%w: %s has no access token; sign in with ChatGPT or run `codex login`", errChatGPTNotSignedIn, path)
	}
	if ts := strings.TrimSpace(doc.LastRefresh); ts != "" {
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			snap.lastRefresh = t.UTC()
		}
	}
	snap.applyClaims()
	if snap.accountID == "" {
		snap.accountID = snap.tokens.AccountID
	}
	if snap.accountID == "" {
		return nil, errors.New("ChatGPT login has no account id; sign in again")
	}
	return snap, nil
}

func (s *chatGPTAuthSnapshot) applyClaims() {
	idClaims, idOK := parseChatGPTJWTPayload(s.tokens.IDToken)
	acClaims, acOK := parseChatGPTJWTPayload(s.tokens.AccessToken)
	if s.accountID == "" {
		if s.tokens.AccountID != "" {
			s.accountID = s.tokens.AccountID
		} else if idOK && idClaims.accountID != "" {
			s.accountID = idClaims.accountID
		} else if acOK && acClaims.accountID != "" {
			s.accountID = acClaims.accountID
		}
	}
	if s.email == "" {
		if idOK && idClaims.email != "" {
			s.email = idClaims.email
		} else if acOK {
			s.email = acClaims.email
		}
	}
	if s.planType == "" {
		if idOK && idClaims.planType != "" {
			s.planType = idClaims.planType
		} else if acOK {
			s.planType = acClaims.planType
		}
	}
	if (idOK && idClaims.fedramp) || (acOK && acClaims.fedramp) {
		s.fedramp = true
	}
	switch {
	case acOK && !acClaims.expiresAt.IsZero():
		s.expiresAt = acClaims.expiresAt
	case idOK && !idClaims.expiresAt.IsZero():
		s.expiresAt = idClaims.expiresAt
	}
}

func chatGPTClientIDValue() string {
	if v := strings.TrimSpace(os.Getenv("CODEX_APP_SERVER_LOGIN_CLIENT_ID")); v != "" {
		return v
	}
	return chatGPTOAuthClientID
}

func chatGPTRefreshURLValue() string {
	if v := strings.TrimSpace(os.Getenv("CODEX_REFRESH_TOKEN_URL_OVERRIDE")); v != "" {
		return v
	}
	return chatGPTRefreshURL
}

type chatGPTAuthStore struct {
	path       string
	refreshURL string

	mu             sync.Mutex
	snap           *chatGPTAuthSnapshot
	loaded         bool
	fileMod        time.Time
	fileSize       int64
	refreshRetryAt time.Time
}

var chatGPTAuthStores sync.Map // map[string]*chatGPTAuthStore

func chatGPTStoreForPath(path, refreshURL string) *chatGPTAuthStore {
	if strings.TrimSpace(path) == "" {
		path = ChatGPTAuthPath()
	}
	v, _ := chatGPTAuthStores.LoadOrStore(path, &chatGPTAuthStore{path: path})
	store := v.(*chatGPTAuthStore)
	if refreshURL != "" {
		store.mu.Lock()
		if store.refreshURL == "" {
			store.refreshURL = refreshURL
		}
		store.mu.Unlock()
	}
	return store
}

func (s *chatGPTAuthStore) loadLocked() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s not found; sign in with ChatGPT or run `codex login`", errChatGPTNotSignedIn, s.path)
		}
		return fmt.Errorf("stat ChatGPT auth file: %w", err)
	}
	if s.loaded && info.ModTime().Equal(s.fileMod) && info.Size() == s.fileSize && s.snap != nil {
		return nil
	}
	snap, err := readChatGPTAuthFile(s.path)
	if err != nil {
		return err
	}
	s.snap = snap
	s.fileMod = info.ModTime()
	s.fileSize = info.Size()
	s.loaded = true
	return nil
}

func (s *chatGPTAuthStore) refreshReasonLocked(now time.Time) string {
	if s.snap == nil {
		return ""
	}
	if !s.snap.expiresAt.IsZero() && !s.snap.expiresAt.After(now.Add(chatGPTRefreshWindow)) {
		return "proactive_expiry"
	}
	if !s.snap.lastRefresh.IsZero() && now.Sub(s.snap.lastRefresh) >= chatGPTRefreshInterval {
		return "scheduled"
	}
	return ""
}

func (s *chatGPTAuthStore) refreshLocked(client *http.Client, reason string) error {
	if s.snap == nil {
		return errors.New("ChatGPT is not signed in; sign in with ChatGPT or run `codex login`")
	}
	if s.snap.tokens.RefreshToken == "" {
		return errors.New("ChatGPT login cannot be refreshed (refresh token missing); sign in again")
	}
	endpoint := s.refreshURL
	if endpoint == "" {
		endpoint = chatGPTRefreshURLValue()
	}
	body, err := json.Marshal(map[string]string{
		"grant_type":     "refresh_token",
		"client_id":      chatGPTClientIDValue(),
		"refresh_token":  s.snap.tokens.RefreshToken,
		"refresh_reason": reason,
	})
	if err != nil {
		return err
	}
	// Token rotation is single-use and must finish even if the triggering
	// request is cancelled, so the refresh uses its own bounded context.
	ctx, cancel := context.WithTimeout(context.Background(), chatGPTRefreshTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("ChatGPT token refresh endpoint is invalid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("originator", chatGPTOriginator)
	req.Header.Set("User-Agent", chatGPTUserAgent)
	hc := client
	if hc == nil {
		hc = &http.Client{Timeout: chatGPTRefreshTimeout, CheckRedirect: refuseChatGPTRedirect}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("ChatGPT token refresh failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Never expose the IdP response body: it can echo credential material.
		return fmt.Errorf("ChatGPT token refresh failed (HTTP %d); sign in again with ChatGPT", resp.StatusCode)
	}
	var out struct {
		IDToken      string `json:"id_token"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || strings.TrimSpace(out.AccessToken) == "" {
		return errors.New("ChatGPT token refresh returned no access token")
	}
	old := *s.snap
	next := chatGPTTokens{
		IDToken:      old.tokens.IDToken,
		AccessToken:  strings.TrimSpace(out.AccessToken),
		RefreshToken: old.tokens.RefreshToken,
		AccountID:    old.tokens.AccountID,
	}
	if v := strings.TrimSpace(out.IDToken); v != "" {
		next.IDToken = v
	}
	if v := strings.TrimSpace(out.RefreshToken); v != "" {
		next.RefreshToken = v
	}
	if v := accountIDFromTokens(next.IDToken, next.AccessToken); v != "" {
		next.AccountID = v
	}
	now := time.Now().UTC()
	accountID := next.AccountID
	if accountID == "" {
		accountID = old.accountID
	}
	updated := &chatGPTAuthSnapshot{
		tokens:      next,
		accountID:   accountID,
		email:       old.email,
		planType:    old.planType,
		fedramp:     old.fedramp,
		lastRefresh: now,
	}
	updated.applyClaims()
	if updated.accountID == "" {
		updated.accountID = old.accountID
	}
	if updated.accountID == "" {
		return errors.New("ChatGPT token refresh returned no account id; sign in again")
	}
	err = updateChatGPTAuthFile(s.path, false, func(doc map[string]json.RawMessage) error {
		setJSONRaw(doc, "auth_mode", "chatgpt")
		tokens := decodeJSONObject(doc["tokens"])
		setJSONRaw(tokens, "access_token", next.AccessToken)
		setJSONRaw(tokens, "refresh_token", next.RefreshToken)
		if next.IDToken != "" {
			setJSONRaw(tokens, "id_token", next.IDToken)
		}
		if next.AccountID != "" {
			setJSONRaw(tokens, "account_id", next.AccountID)
		}
		setJSONObject(doc, "tokens", tokens)
		setJSONRaw(doc, "last_refresh", now.Format(time.RFC3339Nano))
		return nil
	})
	if err != nil {
		// Keep the refreshed tokens in memory; a read-only mounted login can
		// still work for this process. Next requests keep using the cache while
		// the file's modtime/size stay unchanged.
		slog.Warn("[llm] ChatGPT token refreshed in memory but auth file could not be updated", "path", s.path, "err", err)
	} else if info, statErr := os.Stat(s.path); statErr == nil {
		s.fileMod = info.ModTime()
		s.fileSize = info.Size()
	}
	s.snap = updated
	s.loaded = true
	s.refreshRetryAt = time.Time{}
	return nil
}

func (s *chatGPTAuthStore) credentials(ctx context.Context, client *http.Client) (token, accountID string, fedramp bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return "", "", false, err
	}
	now := time.Now()
	if reason := s.refreshReasonLocked(now); reason != "" && s.snap.tokens.RefreshToken != "" && !now.Before(s.refreshRetryAt) {
		if refreshErr := s.refreshLocked(client, reason); refreshErr != nil {
			s.refreshRetryAt = now.Add(30 * time.Second)
			if s.snap.expiresAt.IsZero() || now.Before(s.snap.expiresAt) {
				// The current access token is still valid; try it and let a 401
				// trigger one immediate forced refresh.
			} else {
				return "", "", false, refreshErr
			}
		}
	}
	if s.snap.tokens.AccessToken == "" || s.snap.accountID == "" {
		return "", "", false, errors.New("ChatGPT is not signed in; sign in with ChatGPT or run `codex login`")
	}
	if !s.snap.expiresAt.IsZero() && !now.Before(s.snap.expiresAt) && s.snap.tokens.RefreshToken == "" {
		return "", "", false, errors.New("ChatGPT access token expired; sign in again")
	}
	return s.snap.tokens.AccessToken, s.snap.accountID, s.snap.fedramp, nil
}

// forceRefresh rotates the token after a 401. If another request already
// replaced usedToken, the current token is returned without a second refresh.
func (s *chatGPTAuthStore) forceRefresh(ctx context.Context, client *http.Client, usedToken string) (token, accountID string, fedramp bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return "", "", false, err
	}
	if s.snap == nil || s.snap.tokens.AccessToken == "" {
		return "", "", false, errors.New("ChatGPT is not signed in; sign in with ChatGPT or run `codex login`")
	}
	if usedToken != "" && s.snap.tokens.AccessToken != usedToken {
		return s.snap.tokens.AccessToken, s.snap.accountID, s.snap.fedramp, nil
	}
	if s.snap.tokens.RefreshToken == "" {
		return "", "", false, errors.New("ChatGPT login cannot be refreshed (refresh token missing); sign in again")
	}
	if err := s.refreshLocked(client, "unauthorized_recovery"); err != nil {
		return "", "", false, err
	}
	return s.snap.tokens.AccessToken, s.snap.accountID, s.snap.fedramp, nil
}

// chatGPTAuthTransport injects the shared ChatGPT bearer token, account id and
// Codex originator on every request, and refreshes once after a 401.
type chatGPTAuthTransport struct {
	base       http.RoundTripper
	store      *chatGPTAuthStore
	authClient *http.Client
}

func (t chatGPTAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rawBody, bodyErr := chatGPTRequestBody(req)
	if bodyErr != nil {
		return nil, bodyErr
	}
	token, accountID, fedramp, err := t.store.credentials(req.Context(), t.authClient)
	if err != nil {
		return nil, err
	}
	resp, err := t.send(req, rawBody, token, accountID, fedramp)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	fallbackBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	restore := func() *http.Response {
		resp.Body = io.NopCloser(bytes.NewReader(fallbackBody))
		resp.ContentLength = int64(len(fallbackBody))
		return resp
	}
	if readErr != nil {
		return restore(), nil
	}
	newToken, newAccount, newFedramp, refreshErr := t.store.forceRefresh(req.Context(), t.authClient, token)
	if refreshErr != nil || newToken == "" || newToken == token {
		return restore(), nil
	}
	if newAccount == "" {
		newAccount = accountID
	}
	resp2, err2 := t.send(req, rawBody, newToken, newAccount, newFedramp)
	if err2 != nil {
		return restore(), nil
	}
	return resp2, nil
}

// chatGPTRequestBody captures the outgoing body for a possible 401 replay. Norma
// builds requests from *bytes.Reader (GetBody set); a host-provided request
// without GetBody is read once so the retry still carries its body.
func chatGPTRequestBody(req *http.Request) (string, error) {
	if req.Body == nil {
		return "", nil
	}
	if req.GetBody != nil {
		rc, err := req.GetBody()
		if err == nil {
			defer rc.Close()
			b, readErr := io.ReadAll(rc)
			if readErr == nil {
				return string(b), nil
			}
		}
	}
	b, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return "", fmt.Errorf("read ChatGPT request body: %w", err)
	}
	return string(b), nil
}

func (t chatGPTAuthTransport) send(req *http.Request, rawBody, token, accountID string, fedramp bool) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.Header = req.Header.Clone()
	if req.Body != nil {
		buf := []byte(rawBody)
		out.Body = io.NopCloser(bytes.NewReader(buf))
		out.ContentLength = int64(len(buf))
		out.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(buf)), nil
		}
	}
	out.Header.Set("Authorization", "Bearer "+token)
	if accountID != "" {
		out.Header.Set("chatgpt-account-id", accountID)
	}
	if fedramp {
		out.Header.Set("X-OpenAI-Fedramp", "true")
	}
	if strings.TrimSpace(out.Header.Get("originator")) == "" {
		out.Header.Set("originator", chatGPTOriginator)
	}
	if strings.TrimSpace(out.Header.Get("User-Agent")) == "" {
		out.Header.Set("User-Agent", chatGPTUserAgent)
	}
	return t.base.RoundTrip(out)
}

// updateChatGPTAuthFile rewrites the shared Codex auth.json atomically while
// preserving fields ARTEX does not own. allowCorrupt lets an explicit sign-in
// replace a malformed file; a token refresh refuses to overwrite one.
func updateChatGPTAuthFile(path string, allowCorrupt bool, mutate func(map[string]json.RawMessage) error) error {
	doc := map[string]json.RawMessage{}
	if raw, err := os.ReadFile(path); err == nil {
		if uerr := json.Unmarshal(raw, &doc); uerr != nil || doc == nil {
			if !allowCorrupt {
				return errors.New("ChatGPT auth file is not valid JSON")
			}
			doc = map[string]json.RawMessage{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if doc == nil {
		doc = map[string]json.RawMessage{}
	}
	if err := mutate(doc); err != nil {
		return err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".auth.json-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		// A single-file bind mount (common in Docker) cannot be replaced by
		// rename inside the container (EBUSY); write the opened mount in place
		// as a fallback. Directory/volume paths keep the atomic rename path.
		if writeErr := os.WriteFile(path, data, 0o600); writeErr == nil {
			return nil
		}
		return err
	}
	return nil
}

func decodeJSONObject(raw json.RawMessage) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	if len(raw) == 0 {
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return map[string]json.RawMessage{}
	}
	return out
}

func setJSONRaw(m map[string]json.RawMessage, key string, value any) {
	b, err := json.Marshal(value)
	if err != nil {
		return
	}
	m[key] = b
}

func setJSONObject(m map[string]json.RawMessage, key string, value map[string]json.RawMessage) {
	b, err := json.Marshal(value)
	if err != nil {
		return
	}
	m[key] = b
}

// ChatGPTModelInfo is one model from the ChatGPT Codex catalog.
type ChatGPTModelInfo struct {
	ID            string
	ContextWindow int
}

// ListChatGPTModels fetches the model catalog from the ChatGPT Codex backend
// using the shared login. It refreshes once after a 401.
func ListChatGPTModels(ctx context.Context, baseURL string, client *http.Client) ([]ChatGPTModelInfo, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultChatGPTBaseURL
	}
	baseURL = normalizeChatGPTBaseURL(baseURL)
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second, CheckRedirect: refuseChatGPTRedirect}
	}
	store := chatGPTStoreForPath(ChatGPTAuthPath(), "")
	token, accountID, fedramp, err := store.credentials(ctx, client)
	if err != nil {
		return nil, err
	}
	endpoint := ChatGPTModelsURL(baseURL)
	do := func(tok, acct string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, errors.New("ChatGPT model list URL is invalid")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if acct != "" {
			req.Header.Set("chatgpt-account-id", acct)
		}
		if fedramp {
			req.Header.Set("X-OpenAI-Fedramp", "true")
		}
		req.Header.Set("originator", chatGPTOriginator)
		req.Header.Set("User-Agent", chatGPTUserAgent)
		req.Header.Set("Accept", "application/json")
		return client.Do(req)
	}
	resp, err := do(token, accountID)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		newToken, newAccount, _, rerr := store.forceRefresh(ctx, client, token)
		if rerr != nil || newToken == "" || newToken == token {
			return nil, errors.New("ChatGPT model list returned HTTP 401; sign in again")
		}
		if newAccount == "" {
			newAccount = accountID
		}
		resp, err = do(newToken, newAccount)
		if err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ChatGPT model list failed (HTTP %d)", resp.StatusCode)
	}
	var parsed struct {
		Models []struct {
			Slug          string `json:"slug"`
			ContextWindow int    `json:"context_window"`
		} `json:"models"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, errors.New("ChatGPT model list response is not valid JSON")
	}
	out := make([]ChatGPTModelInfo, 0, len(parsed.Models))
	seen := make(map[string]bool, len(parsed.Models))
	for _, m := range parsed.Models {
		id := strings.TrimSpace(m.Slug)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, ChatGPTModelInfo{ID: id, ContextWindow: m.ContextWindow})
	}
	return out, nil
}

// ChatGPTDeviceLogin is a pending device-code sign-in. Its fields are safe to
// show in the UI; the issuer stays internal.
type ChatGPTDeviceLogin struct {
	DeviceAuthID    string        `json:"device_auth_id"`
	UserCode        string        `json:"user_code"`
	VerificationURL string        `json:"verification_url"`
	Interval        time.Duration `json:"-"`
	IntervalSeconds int           `json:"interval_seconds"`
	ExpiresAt       time.Time     `json:"expires_at"`
	issuer          string
}

// ChatGPTLoginResult is returned once a device sign-in has been exchanged and
// persisted.
type ChatGPTLoginResult struct {
	Auth ChatGPTAuthStatus `json:"auth"`
}

// ErrChatGPTLoginPending reports that the user has not approved the device code
// yet; callers should poll again after Interval.
var ErrChatGPTLoginPending = errors.New("ChatGPT sign-in pending")

type chatGPTFlexInt int

func (f *chatGPTFlexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	*f = chatGPTFlexInt(n)
	return nil
}

func normalizeChatGPTAuthIssuer(issuer string) string {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	if issuer == "" {
		return chatGPTIssuer
	}
	return issuer
}

func refuseChatGPTRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func chatGPTAuthClientOrNil(client *http.Client) *http.Client {
	if client != nil {
		return client
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: refuseChatGPTRedirect}
}

func chatGPTAuthRequest(ctx context.Context, client *http.Client, method, endpoint, contentType string, body []byte, originator bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("ChatGPT auth endpoint is invalid")
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	if originator {
		req.Header.Set("originator", chatGPTOriginator)
	}
	req.Header.Set("User-Agent", chatGPTUserAgent)
	return chatGPTAuthClientOrNil(client).Do(req)
}

// StartChatGPTDeviceLogin begins the Codex device-code sign-in flow. It returns
// a verification URL and one-time code; PollChatGPTDeviceLogin completes it.
func StartChatGPTDeviceLogin(ctx context.Context, client *http.Client, issuer string) (*ChatGPTDeviceLogin, error) {
	issuer = normalizeChatGPTAuthIssuer(issuer)
	payload, _ := json.Marshal(map[string]string{"client_id": chatGPTClientIDValue()})
	endpoint := issuer + "/api/accounts/deviceauth/usercode"
	resp, err := chatGPTAuthRequest(ctx, client, http.MethodPost, endpoint, "application/json", payload, true)
	if err != nil {
		return nil, fmt.Errorf("ChatGPT sign-in could not be started: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, chatGPTMaxAuthBody))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ChatGPT sign-in could not be started (HTTP %d)", resp.StatusCode)
	}
	var out struct {
		DeviceAuthID string         `json:"device_auth_id"`
		UserCode     string         `json:"user_code"`
		UserCodeAlt  string         `json:"usercode"`
		Interval     chatGPTFlexInt `json:"interval"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("ChatGPT sign-in response was not valid JSON")
	}
	code := strings.TrimSpace(out.UserCode)
	if code == "" {
		code = strings.TrimSpace(out.UserCodeAlt)
	}
	if strings.TrimSpace(out.DeviceAuthID) == "" || code == "" {
		return nil, errors.New("ChatGPT sign-in response was missing the device code")
	}
	interval := time.Duration(out.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	return &ChatGPTDeviceLogin{
		DeviceAuthID:    out.DeviceAuthID,
		UserCode:        code,
		VerificationURL: issuer + "/codex/device",
		Interval:        interval,
		IntervalSeconds: int(interval / time.Second),
		ExpiresAt:       time.Now().Add(chatGPTDeviceExpiry),
		issuer:          issuer,
	}, nil
}

// PollChatGPTDeviceLogin polls the device endpoint once. While the user has not
// approved the code it returns ErrChatGPTLoginPending. On approval it exchanges
// the authorization code, saves the tokens into the shared auth.json, and
// returns the resulting login status.
func PollChatGPTDeviceLogin(ctx context.Context, client *http.Client, login *ChatGPTDeviceLogin) (*ChatGPTLoginResult, error) {
	if login == nil {
		return nil, errors.New("ChatGPT sign-in session is missing")
	}
	if !login.ExpiresAt.IsZero() && time.Now().After(login.ExpiresAt) {
		return nil, errors.New("ChatGPT sign-in expired; start again")
	}
	issuer := normalizeChatGPTAuthIssuer(login.issuer)
	payload, _ := json.Marshal(map[string]string{
		"device_auth_id": login.DeviceAuthID,
		"user_code":      login.UserCode,
	})
	endpoint := issuer + "/api/accounts/deviceauth/token"
	resp, err := chatGPTAuthRequest(ctx, client, http.MethodPost, endpoint, "application/json", payload, true)
	if err != nil {
		return nil, fmt.Errorf("ChatGPT sign-in could not be checked: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, chatGPTMaxAuthBody))
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests:
		return nil, ErrChatGPTLoginPending
	default:
		return nil, fmt.Errorf("ChatGPT sign-in failed (HTTP %d)", resp.StatusCode)
	}
	var codeResp struct {
		AuthorizationCode string `json:"authorization_code"`
		CodeVerifier      string `json:"code_verifier"`
	}
	if err := json.Unmarshal(raw, &codeResp); err != nil {
		return nil, errors.New("ChatGPT sign-in response was not valid JSON")
	}
	if strings.TrimSpace(codeResp.AuthorizationCode) == "" || strings.TrimSpace(codeResp.CodeVerifier) == "" {
		return nil, errors.New("ChatGPT sign-in response was missing the authorization code")
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", chatGPTClientIDValue())
	form.Set("code", codeResp.AuthorizationCode)
	form.Set("redirect_uri", issuer+"/deviceauth/callback")
	form.Set("code_verifier", codeResp.CodeVerifier)
	tokenResp, err := chatGPTAuthRequest(ctx, client, http.MethodPost, issuer+"/oauth/token", "application/x-www-form-urlencoded", []byte(form.Encode()), true)
	if err != nil {
		return nil, fmt.Errorf("ChatGPT sign-in token exchange failed: %w", err)
	}
	tokenRaw, _ := io.ReadAll(io.LimitReader(tokenResp.Body, chatGPTMaxAuthBody))
	_ = tokenResp.Body.Close()
	if tokenResp.StatusCode < 200 || tokenResp.StatusCode >= 300 {
		return nil, fmt.Errorf("ChatGPT sign-in token exchange failed (HTTP %d)", tokenResp.StatusCode)
	}
	var tokens struct {
		IDToken      string `json:"id_token"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tokenRaw, &tokens); err != nil {
		return nil, errors.New("ChatGPT token exchange response was not valid JSON")
	}
	tokens.IDToken = strings.TrimSpace(tokens.IDToken)
	tokens.AccessToken = strings.TrimSpace(tokens.AccessToken)
	tokens.RefreshToken = strings.TrimSpace(tokens.RefreshToken)
	if tokens.IDToken == "" || tokens.AccessToken == "" || tokens.RefreshToken == "" {
		return nil, errors.New("ChatGPT token exchange response was missing tokens")
	}
	accountID := accountIDFromTokens(tokens.IDToken, tokens.AccessToken)
	if accountID == "" {
		return nil, errors.New("ChatGPT sign-in response was missing the account id")
	}
	path := ChatGPTAuthPath()
	now := time.Now().UTC()
	err = updateChatGPTAuthFile(path, true, func(doc map[string]json.RawMessage) error {
		setJSONRaw(doc, "auth_mode", "chatgpt")
		doc["OPENAI_API_KEY"] = json.RawMessage("null")
		tokensMap := map[string]json.RawMessage{}
		setJSONRaw(tokensMap, "id_token", tokens.IDToken)
		setJSONRaw(tokensMap, "access_token", tokens.AccessToken)
		setJSONRaw(tokensMap, "refresh_token", tokens.RefreshToken)
		setJSONRaw(tokensMap, "account_id", accountID)
		setJSONRaw(tokensMap, "oauth_provenance", map[string]string{
			"issuer":    issuer,
			"client_id": chatGPTClientIDValue(),
		})
		setJSONRaw(tokensMap, "login_owner_id", randomLoginOwnerID())
		setJSONObject(doc, "tokens", tokensMap)
		setJSONRaw(doc, "last_refresh", now.Format(time.RFC3339Nano))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("save ChatGPT login: %w", err)
	}
	if store := chatGPTStoreForPath(path, ""); store != nil {
		store.mu.Lock()
		store.loaded = false
		store.snap = nil
		store.mu.Unlock()
	}
	status := ChatGPTAuthStatusAt(path)
	if !status.LoggedIn {
		if status.Error != "" {
			return nil, errors.New(status.Error)
		}
		return nil, errors.New("ChatGPT sign-in did not produce a usable login")
	}
	return &ChatGPTLoginResult{Auth: status}, nil
}

func randomLoginOwnerID() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}
