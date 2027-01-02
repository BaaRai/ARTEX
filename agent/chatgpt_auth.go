package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// SIGNChatGPT subscription support follows OpenAI's Sign in with ChatGPT
// open-source token-sharing flow:
//
//	https://developers.openai.com/siwc/token-sharing-open-source/sign-in
//
// The application registers a per-account client through dynamic registration,
// validates the ID token against OpenAI's JWKS, stores one protected credential
// record per issued client ID, refreshes access tokens with the rotating refresh
// token, and sends eligible Responses API requests to https://api.openai.com/v1
// with store:false and stream:true.
//
// No Codex auth.json or ChatGPT backend-api endpoint is used.

const (
	DefaultChatGPTBaseURL = "https://api.openai.com/v1"
	// DefaultChatGPTIssuer is the production OpenAI issuer for Sign in with ChatGPT.
	DefaultChatGPTIssuer = "https://auth.openai.com"

	siwcResource      = "https://api.openai.com/v1"
	siwcAgentName     = "ARTEX"
	siwcDynamicClient = "dynamic_agent_client"
	siwcPlanScope     = "chatgpt.tokens.use.direct"
	siwcScopes        = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
	siwcCallbackPath  = "/auth/callback"

	siwcCredentialDirEnv = "ARTEX_SIWC_DIR"
	siwcHostIDEnv        = "ARTEX_SIWC_HOST_ID"

	siwcRefreshWindow  = 5 * time.Minute
	siwcRefreshTimeout = 45 * time.Second
	siwcHTTPTimeout    = 30 * time.Second
	siwcLoginTTL       = 10 * time.Minute
	siwcMaxBody        = 1 << 20
)

var (
	errChatGPTNotSignedIn = errors.New("ChatGPT is not signed in")

	siwcClientIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)

	siwcDirMu       sync.RWMutex
	siwcDirOverride string
	siwcHostMu      sync.Mutex
)

// SetChatGPTCredentialDir configures the default directory for SIWC host and
// account credential records. ARTEX_SIWC_DIR takes precedence over this value.
func SetChatGPTCredentialDir(dir string) {
	siwcDirMu.Lock()
	siwcDirOverride = strings.TrimSpace(dir)
	siwcDirMu.Unlock()
}

// ChatGPTCredentialDir returns the protected directory holding the SIWC host ID,
// active-account pointer, and one credential record per issued client ID.
func ChatGPTCredentialDir() string {
	if env := strings.TrimSpace(os.Getenv(siwcCredentialDirEnv)); env != "" {
		return absoluteCleanPath(env)
	}
	siwcDirMu.RLock()
	dir := siwcDirOverride
	siwcDirMu.RUnlock()
	if dir != "" {
		return absoluteCleanPath(dir)
	}
	if cfg, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfg) != "" {
		return absoluteCleanPath(filepath.Join(cfg, "artex", "siwc"))
	}
	return absoluteCleanPath(filepath.Join(".", "siwc"))
}

func absoluteCleanPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if abs, err := filepath.Abs(path); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(path)
}

// PrepareChatGPTCredentialDir creates and tightens the credential directory.
// It refuses symlinks so a server process never chmods a redirected path.
func PrepareChatGPTCredentialDir() (string, error) {
	dir := ChatGPTCredentialDir()
	if dir == "" {
		return "", errors.New("ChatGPT credential directory is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create ChatGPT credential directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("stat ChatGPT credential directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", errors.New("ChatGPT credential path must be a real directory, not a symlink")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("restrict ChatGPT credential directory: %w", err)
	}
	return dir, nil
}

// SIWC host IDs accepted by the documentation.
func validSIWCHostID(id string) bool {
	switch {
	case strings.HasPrefix(id, "urn:uuid:"):
		u := strings.TrimPrefix(id, "urn:uuid:")
		return len(u) == 36 && isUUID(u)
	case strings.HasPrefix(id, "urn:ietf:params:oauth:jwk-thumbprint:"):
		return len(strings.TrimPrefix(id, "urn:ietf:params:oauth:jwk-thumbprint:")) > 0 && !strings.ContainsAny(id, " \t\r\n")
	case strings.HasPrefix(id, "did:key:"):
		return len(strings.TrimPrefix(id, "did:key:")) > 0 && !strings.ContainsAny(id, " \t\r\n")
	default:
		return false
	}
}

func isUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func randomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

type siwcHostFile struct {
	ExtAgentHostID string `json:"ext_agent_host_id"`
}

func hostIDPath(dir string) string { return filepath.Join(dir, "host.json") }

// readSIWCHostID reads, validates, or (when create is true) creates the stable
// host ID. ARTEX_SIWC_HOST_ID overrides and persists the identifier, which
// supports the documented self-hosted VM credential import flow.
func readSIWCHostID(create bool) (string, error) {
	dir := ChatGPTCredentialDir()
	if create {
		var err error
		if dir, err = PrepareChatGPTCredentialDir(); err != nil {
			return "", err
		}
	}
	if env := strings.TrimSpace(os.Getenv(siwcHostIDEnv)); env != "" {
		if !validSIWCHostID(env) {
			return "", fmt.Errorf("invalid %s value: use urn:uuid:, urn:ietf:params:oauth:jwk-thumbprint:, or did:key:", siwcHostIDEnv)
		}
		if create {
			siwcHostMu.Lock()
			defer siwcHostMu.Unlock()
			if err := writeHostFile(dir, env); err != nil {
				return "", err
			}
		}
		return env, nil
	}
	path := hostIDPath(dir)
	raw, err := os.ReadFile(path)
	if err == nil {
		var doc siwcHostFile
		if uerr := json.Unmarshal(raw, &doc); uerr != nil {
			return "", errors.New("ChatGPT host.json is not valid JSON")
		}
		id := strings.TrimSpace(doc.ExtAgentHostID)
		if !validSIWCHostID(id) {
			return "", errors.New("ChatGPT host.json contains an invalid ext_agent_host_id")
		}
		return id, nil
	}
	if !os.IsNotExist(err) {
		return "", fmt.Errorf("read ChatGPT host.json: %w", err)
	}
	if !create {
		return "", nil
	}
	siwcHostMu.Lock()
	defer siwcHostMu.Unlock()
	// Recheck under the lock in case another sign-in started concurrently.
	if raw, err := os.ReadFile(path); err == nil {
		var doc siwcHostFile
		if json.Unmarshal(raw, &doc) == nil && validSIWCHostID(strings.TrimSpace(doc.ExtAgentHostID)) {
			return strings.TrimSpace(doc.ExtAgentHostID), nil
		}
	}
	uuid, err := randomUUIDv4()
	if err != nil {
		return "", fmt.Errorf("generate ChatGPT host ID: %w", err)
	}
	id := "urn:uuid:" + uuid
	if err := writeHostFile(dir, id); err != nil {
		return "", err
	}
	return id, nil
}

func writeHostFile(dir, id string) error {
	data, err := json.MarshalIndent(siwcHostFile{ExtAgentHostID: id}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(hostIDPath(dir), append(data, '\n'), 0o600)
}

func validSIWCClientID(id string) bool {
	return id != "" && id != siwcDynamicClient && siwcClientIDPattern.MatchString(id)
}

// siwcAccount is one protected credential record per issued client ID.
type siwcAccount struct {
	Email          string    `json:"email,omitempty"`
	Issuer         string    `json:"issuer"`
	Subject        string    `json:"subject"`
	ClientID       string    `json:"client_id"`
	ExtAgentHostID string    `json:"ext_agent_host_id"`
	IDToken        string    `json:"id_token,omitempty"`
	AccessToken    string    `json:"access_token,omitempty"`
	RefreshToken   string    `json:"refresh_token,omitempty"`
	TokenType      string    `json:"token_type,omitempty"`
	ExpiresIn      int       `json:"expires_in,omitempty"`
	Scopes         []string  `json:"scopes,omitempty"`
	SavedAt        time.Time `json:"saved_at,omitempty"`
}

func (a *siwcAccount) hasTokens() bool {
	return a != nil && (strings.TrimSpace(a.AccessToken) != "" || strings.TrimSpace(a.RefreshToken) != "")
}

func (a *siwcAccount) planEnabled() bool {
	return a != nil && slices.Contains(a.Scopes, siwcPlanScope)
}

func (a *siwcAccount) expiresAt() time.Time {
	if a == nil || a.SavedAt.IsZero() || a.ExpiresIn <= 0 {
		return time.Time{}
	}
	return a.SavedAt.Add(time.Duration(a.ExpiresIn) * time.Second)
}

func (a *siwcAccount) usable(now time.Time) bool {
	if !a.hasTokens() || !a.planEnabled() {
		return false
	}
	if strings.TrimSpace(a.AccessToken) == "" {
		return strings.TrimSpace(a.RefreshToken) != ""
	}
	exp := a.expiresAt()
	return exp.IsZero() || now.Before(exp) || strings.TrimSpace(a.RefreshToken) != ""
}

func (a *siwcAccount) label() string {
	if a == nil {
		return ""
	}
	email := strings.TrimSpace(a.Email)
	id := strings.TrimSpace(a.ClientID)
	short := id
	if len(short) > 8 {
		short = short[len(short)-8:]
	}
	if email != "" {
		if short != "" {
			return email + " · " + short
		}
		return email
	}
	return id
}

// ChatGPTAccountStatus is the public (token-free) view of one registration.
type ChatGPTAccountStatus struct {
	ClientID    string     `json:"client_id"`
	Email       string     `json:"email,omitempty"`
	Label       string     `json:"label"`
	Active      bool       `json:"active"`
	SignedIn    bool       `json:"signed_in"`
	PlanEnabled bool       `json:"plan_enabled"`
	Scopes      []string   `json:"scopes,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

// ChatGPTAuthStatus is the public SIWC account/session view used by the UI.
type ChatGPTAuthStatus struct {
	LoggedIn       bool                   `json:"logged_in"`
	PlanEnabled    bool                   `json:"plan_enabled"`
	Email          string                 `json:"email,omitempty"`
	ActiveClientID string                 `json:"active_client_id,omitempty"`
	HostID         string                 `json:"host_id,omitempty"`
	CredentialDir  string                 `json:"credential_dir,omitempty"`
	Accounts       []ChatGPTAccountStatus `json:"accounts"`
	Error          string                 `json:"error,omitempty"`
}

type chatGPTAuthStore struct {
	dir    string
	issuer string

	mu          sync.Mutex
	discoveries map[string]siwcDiscoveryCache
	jwks        map[string]siwcJWKSCache
}

var chatGPTAuthStores sync.Map // map[string]*chatGPTAuthStore

func chatGPTStoreFor(dir, issuer string) *chatGPTAuthStore {
	if dir == "" {
		dir = ChatGPTCredentialDir()
	}
	dir = absoluteCleanPath(dir)
	v, _ := chatGPTAuthStores.LoadOrStore(dir, &chatGPTAuthStore{
		dir:         dir,
		issuer:      strings.TrimRight(strings.TrimSpace(issuer), "/"),
		discoveries: map[string]siwcDiscoveryCache{},
		jwks:        map[string]siwcJWKSCache{},
	})
	st := v.(*chatGPTAuthStore)
	if issuer = strings.TrimRight(strings.TrimSpace(issuer), "/"); issuer != "" {
		st.mu.Lock()
		if st.issuer == "" {
			st.issuer = issuer
		}
		st.mu.Unlock()
	}
	return st
}

func accountsDir(dir string) string { return filepath.Join(dir, "accounts") }
func accountPath(dir, clientID string) string {
	return filepath.Join(accountsDir(dir), clientID+".json")
}
func activePath(dir string) string { return filepath.Join(dir, "active.json") }

type siwcActiveFile struct {
	ClientID string `json:"client_id"`
}

func readAccountFile(path string) (*siwcAccount, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a siwcAccount
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("parse ChatGPT credential record %s: %w", filepath.Base(path), err)
	}
	if !validSIWCClientID(a.ClientID) {
		return nil, errors.New("ChatGPT credential record has an invalid client_id")
	}
	if a.Issuer == "" {
		return nil, errors.New("ChatGPT credential record is missing issuer")
	}
	if a.Subject == "" && (a.AccessToken != "" || a.RefreshToken != "") {
		return nil, errors.New("ChatGPT credential record is missing verified subject")
	}
	return &a, nil
}

func (s *chatGPTAuthStore) loadAccountsLocked() ([]*siwcAccount, error) {
	dir := accountsDir(s.dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read ChatGPT accounts directory: %w", err)
	}
	var accounts []*siwcAccount
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		a, err := readAccountFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		accounts = append(accounts, a)
	}
	sort.Slice(accounts, func(i, j int) bool {
		ai, aj := accounts[i], accounts[j]
		if ai.Email != aj.Email {
			return ai.Email < aj.Email
		}
		return ai.ClientID < aj.ClientID
	})
	return accounts, errors.Join(errs...)
}

func (s *chatGPTAuthStore) readActiveIDLocked() (string, error) {
	raw, err := os.ReadFile(activePath(s.dir))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read ChatGPT active account: %w", err)
	}
	var doc siwcActiveFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", errors.New("ChatGPT active.json is not valid JSON")
	}
	id := strings.TrimSpace(doc.ClientID)
	if id != "" && !validSIWCClientID(id) {
		return "", errors.New("ChatGPT active.json contains an invalid client_id")
	}
	return id, nil
}

func (s *chatGPTAuthStore) resolveActiveLocked() (*siwcAccount, error) {
	activeID, err := s.readActiveIDLocked()
	if err != nil {
		return nil, err
	}
	if activeID != "" {
		a, err := readAccountFile(accountPath(s.dir, activeID))
		if err != nil {
			if os.IsNotExist(err) {
				return nil, fmt.Errorf("%w: active ChatGPT registration is missing", errChatGPTNotSignedIn)
			}
			return nil, err
		}
		return a, nil
	}
	accounts, listErr := s.loadAccountsLocked()
	if len(accounts) == 1 {
		return accounts[0], listErr
	}
	if listErr != nil {
		return nil, listErr
	}
	return nil, fmt.Errorf("%w: no active ChatGPT account; continue with ChatGPT in System -> LLM", errChatGPTNotSignedIn)
}

func (s *chatGPTAuthStore) loadAccountLocked(clientID string) (*siwcAccount, error) {
	if !validSIWCClientID(clientID) {
		return nil, errors.New("invalid ChatGPT client_id")
	}
	a, err := readAccountFile(accountPath(s.dir, clientID))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: saved ChatGPT registration not found", errChatGPTNotSignedIn)
		}
		return nil, err
	}
	return a, nil
}

func (s *chatGPTAuthStore) saveAccountLocked(a *siwcAccount) error {
	if !validSIWCClientID(a.ClientID) {
		return errors.New("invalid ChatGPT client_id")
	}
	dir := accountsDir(s.dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create ChatGPT accounts directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("restrict ChatGPT accounts directory: %w", err)
	}
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(accountPath(s.dir, a.ClientID), append(data, '\n'), 0o600)
}

func (s *chatGPTAuthStore) writeActiveLocked(clientID string) error {
	if clientID != "" && !validSIWCClientID(clientID) {
		return errors.New("invalid ChatGPT client_id")
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create ChatGPT credential directory: %w", err)
	}
	data, err := json.MarshalIndent(siwcActiveFile{ClientID: clientID}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(activePath(s.dir), append(data, '\n'), 0o600)
}

// writeAtomicFile replaces path atomically with owner-only permissions. If the
// rename is refused (for example on an unusual bind mount), it falls back to an
// in-place write of the same data.
func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		if werr := os.WriteFile(path, data, perm); werr == nil {
			_ = os.Chmod(path, perm)
			return nil
		}
		return err
	}
	return nil
}

func (s *chatGPTAuthStore) issuerFor(a *siwcAccount) string {
	if a != nil && strings.TrimSpace(a.Issuer) != "" {
		return strings.TrimRight(strings.TrimSpace(a.Issuer), "/")
	}
	if strings.TrimSpace(s.issuer) != "" {
		return strings.TrimRight(strings.TrimSpace(s.issuer), "/")
	}
	return DefaultChatGPTIssuer
}

func (s *chatGPTAuthStore) credentials(ctx context.Context, client *http.Client) (string, *siwcAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.resolveActiveLocked()
	if err != nil {
		return "", nil, err
	}
	if !a.hasTokens() {
		return "", nil, fmt.Errorf("%w: active account has no saved tokens", errChatGPTNotSignedIn)
	}
	if !a.planEnabled() {
		return "", nil, errors.New("ChatGPT plan use is not enabled for the active account; continue with ChatGPT and grant ChatGPT plan usage")
	}
	now := time.Now().UTC()
	if strings.TrimSpace(a.AccessToken) == "" || s.needsRefreshLocked(a, now) {
		if strings.TrimSpace(a.RefreshToken) == "" {
			if strings.TrimSpace(a.AccessToken) == "" || !a.expiresAt().IsZero() && !now.Before(a.expiresAt()) {
				return "", nil, fmt.Errorf("%w: access token expired and no refresh token is available", errChatGPTNotSignedIn)
			}
		} else if err := s.refreshLocked(ctx, client, a, now); err != nil {
			if strings.TrimSpace(a.AccessToken) == "" || (!a.expiresAt().IsZero() && !now.Before(a.expiresAt())) {
				return "", nil, err
			}
			// Keep using a still-valid access token after a transient refresh failure.
			if !errors.Is(err, errChatGPTRefreshTokenUnusable) {
				slog.Warn("[llm] ChatGPT token refresh failed; using the still-valid access token", "client_id", a.ClientID, "err", err)
			}
		}
	}
	if !a.planEnabled() {
		return "", nil, errors.New("ChatGPT plan use is not enabled for the active account")
	}
	if strings.TrimSpace(a.AccessToken) == "" {
		return "", nil, fmt.Errorf("%w: active account has no access token", errChatGPTNotSignedIn)
	}
	return a.AccessToken, a, nil
}

func (s *chatGPTAuthStore) forceRefresh(ctx context.Context, client *http.Client, usedToken string) (string, *siwcAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.resolveActiveLocked()
	if err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(a.AccessToken) != "" && a.AccessToken != usedToken {
		return a.AccessToken, a, nil
	}
	if strings.TrimSpace(a.RefreshToken) == "" {
		return "", nil, fmt.Errorf("%w: refresh token is missing; continue with ChatGPT", errChatGPTNotSignedIn)
	}
	if err := s.refreshLocked(ctx, client, a, time.Now().UTC()); err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(a.AccessToken) == "" {
		return "", nil, fmt.Errorf("%w: refreshed account has no access token", errChatGPTNotSignedIn)
	}
	return a.AccessToken, a, nil
}

func (s *chatGPTAuthStore) needsRefreshLocked(a *siwcAccount, now time.Time) bool {
	exp := a.expiresAt()
	if !exp.IsZero() && !now.Add(siwcRefreshWindow).Before(exp) {
		return true
	}
	return false
}

// ChatGPTAuthAvailable reports whether the active SIWC account has usable
// credentials with the ChatGPT plan usage scope granted.
func ChatGPTAuthAvailable() bool {
	dir := ChatGPTCredentialDir()
	st := chatGPTStoreFor(dir, "")
	st.mu.Lock()
	defer st.mu.Unlock()
	a, err := st.resolveActiveLocked()
	return err == nil && a.usable(time.Now().UTC())
}

// ChatGPTAuthStatusNow returns the token-free status of all saved registrations
// and the active account.
func ChatGPTAuthStatusNow() ChatGPTAuthStatus {
	dir := ChatGPTCredentialDir()
	st := chatGPTStoreFor(dir, "")
	status := ChatGPTAuthStatus{CredentialDir: dir, Accounts: []ChatGPTAccountStatus{}}
	if hostID, err := readSIWCHostID(false); err == nil {
		status.HostID = hostID
	} else {
		status.Error = err.Error()
	}
	st.mu.Lock()
	accounts, listErr := st.loadAccountsLocked()
	if listErr != nil && status.Error == "" {
		status.Error = listErr.Error()
	}
	activeID, activeErr := st.readActiveIDLocked()
	if activeErr != nil && status.Error == "" {
		status.Error = activeErr.Error()
	}
	if activeID == "" && len(accounts) == 1 {
		activeID = accounts[0].ClientID
	}
	now := time.Now().UTC()
	var active *siwcAccount
	for _, a := range accounts {
		isActive := a.ClientID == activeID
		if isActive {
			active = a
		}
		as := ChatGPTAccountStatus{
			ClientID:    a.ClientID,
			Email:       a.Email,
			Label:       a.label(),
			Active:      isActive,
			SignedIn:    a.hasTokens(),
			PlanEnabled: a.planEnabled(),
			Scopes:      append([]string(nil), a.Scopes...),
		}
		if exp := a.expiresAt(); !exp.IsZero() {
			e := exp
			as.ExpiresAt = &e
		}
		status.Accounts = append(status.Accounts, as)
	}
	if active != nil {
		status.ActiveClientID = active.ClientID
		status.Email = active.Email
		status.LoggedIn = active.hasTokens()
		status.PlanEnabled = active.planEnabled()
		if !active.usable(now) && status.Error == "" {
			if !status.LoggedIn {
				status.Error = ""
			} else if !status.PlanEnabled {
				status.Error = "ChatGPT plan use is not enabled for this account"
			} else {
				status.Error = "ChatGPT session needs to be renewed"
			}
		}
	}
	st.mu.Unlock()
	return status
}

// SetChatGPTActiveAccount selects the saved registration used by the provider.
func SetChatGPTActiveAccount(clientID string) (ChatGPTAuthStatus, error) {
	st := chatGPTStoreFor(ChatGPTCredentialDir(), "")
	st.mu.Lock()
	if _, err := st.loadAccountLocked(strings.TrimSpace(clientID)); err != nil {
		st.mu.Unlock()
		return ChatGPTAuthStatus{}, err
	}
	if err := st.writeActiveLocked(strings.TrimSpace(clientID)); err != nil {
		st.mu.Unlock()
		return ChatGPTAuthStatus{}, err
	}
	st.mu.Unlock()
	return ChatGPTAuthStatusNow(), nil
}

// ChatGPTLogoutResult reports whether remote revocation succeeded and carries
// the refreshed account status.
type ChatGPTLogoutResult struct {
	Revoked bool              `json:"revoked"`
	Warning string            `json:"warning,omitempty"`
	Auth    ChatGPTAuthStatus `json:"auth"`
}

// LogoutChatGPT revokes the renewable session when possible, then clears the
// account's tokens while retaining the client/account mapping and host ID.
func LogoutChatGPT(ctx context.Context, client *http.Client, clientID string) (ChatGPTLogoutResult, error) {
	st := chatGPTStoreFor(ChatGPTCredentialDir(), "")
	st.mu.Lock()
	var a *siwcAccount
	var err error
	if strings.TrimSpace(clientID) == "" {
		a, err = st.resolveActiveLocked()
	} else {
		a, err = st.loadAccountLocked(strings.TrimSpace(clientID))
	}
	if err != nil {
		st.mu.Unlock()
		return ChatGPTLogoutResult{}, err
	}
	revoked := false
	warning := ""
	refreshToken := strings.TrimSpace(a.RefreshToken)
	if refreshToken != "" {
		d, derr := st.discoveryLocked(ctx, client, st.issuerFor(a))
		if derr != nil {
			warning = "Remote revocation was not confirmed: " + derr.Error()
		} else if strings.TrimSpace(d.RevocationEndpoint) == "" {
			warning = "Remote revocation was not confirmed: revocation endpoint unavailable"
		} else {
			form := url.Values{
				"token":           {refreshToken},
				"token_type_hint": {"refresh_token"},
				"client_id":       {a.ClientID},
			}
			if rerr := revokeSIWCToken(ctx, client, d.RevocationEndpoint, form); rerr != nil {
				warning = "Remote revocation was not confirmed: " + rerr.Error()
			} else {
				revoked = true
			}
		}
	} else {
		revoked = true
	}
	a.AccessToken = ""
	a.RefreshToken = ""
	a.IDToken = ""
	a.TokenType = ""
	a.ExpiresIn = 0
	a.Scopes = nil
	a.SavedAt = time.Time{}
	if serr := st.saveAccountLocked(a); serr != nil {
		st.mu.Unlock()
		return ChatGPTLogoutResult{}, serr
	}
	st.mu.Unlock()
	return ChatGPTLogoutResult{Revoked: revoked, Warning: warning, Auth: ChatGPTAuthStatusNow()}, nil
}

func revokeSIWCToken(ctx context.Context, client *http.Client, endpoint string, form url.Values) error {
	hc := siwcHTTPClient(client)
	encoded := form.Encode()
	var lastErr error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 150 * time.Millisecond):
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, siwcHTTPTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, strings.NewReader(encoded))
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, siwcMaxBody))
		resp.Body.Close()
		cancel()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		lastErr = fmt.Errorf("revocation endpoint returned HTTP %d", resp.StatusCode)
		if resp.StatusCode < 500 {
			break
		}
	}
	return lastErr
}

// ---- model list ----

type ChatGPTModelInfo struct {
	ID            string `json:"id"`
	DisplayName   string `json:"display_name,omitempty"`
	ContextWindow int    `json:"context_window,omitempty"`
}

func ChatGPTModelsURL(baseURL string) string {
	return strings.TrimRight(normalizeChatGPTBaseURL(baseURL), "/") + "/models"
}

func ListChatGPTModels(ctx context.Context, baseURL string, client *http.Client) ([]ChatGPTModelInfo, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultChatGPTBaseURL
	}
	endpoint := ChatGPTModelsURL(baseURL)
	hc := siwcHTTPClient(client)
	st := chatGPTStoreFor(ChatGPTCredentialDir(), "")
	token, _, err := st.credentials(ctx, hc)
	if err != nil {
		return nil, err
	}
	do := func(tok string) (*http.Response, context.CancelFunc, error) {
		reqCtx, cancel := context.WithTimeout(ctx, siwcHTTPTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		return resp, cancel, nil
	}
	resp, cancel, err := do(token)
	if err != nil {
		return nil, fmt.Errorf("list ChatGPT models: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, siwcMaxBody))
		resp.Body.Close()
		cancel()
		newToken, _, rerr := st.forceRefresh(ctx, hc, token)
		if rerr != nil {
			return nil, rerr
		}
		resp, cancel, err = do(newToken)
		if err != nil {
			return nil, fmt.Errorf("list ChatGPT models: %w", err)
		}
	}
	defer cancel()
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read ChatGPT model list: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ChatGPT model list failed (HTTP %d): %s", resp.StatusCode, siwcAPIErrorSummary(raw))
	}
	var doc struct {
		Models []struct {
			Slug          string `json:"slug"`
			DisplayName   string `json:"display_name"`
			Visibility    string `json:"visibility"`
			ContextWindow int    `json:"context_window"`
		} `json:"models"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("ChatGPT model list returned invalid JSON")
	}
	out := make([]ChatGPTModelInfo, 0, len(doc.Models))
	for _, m := range doc.Models {
		slug := strings.TrimSpace(m.Slug)
		if slug == "" {
			continue
		}
		if m.Visibility != "" && m.Visibility != "list" {
			continue
		}
		out = append(out, ChatGPTModelInfo{ID: slug, DisplayName: m.DisplayName, ContextWindow: m.ContextWindow})
	}
	return out, nil
}

// siwcAPIErrorSummary extracts a bounded diagnostic from a Responses/Models
// error body without including credentials.
func siwcAPIErrorSummary(raw []byte) string {
	var body struct {
		Detail string `json:"detail"`
		Error  *struct {
			Message string `json:"message"`
			Code    string `json:"code"`
			Param   string `json:"param"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &body) == nil {
		if body.Error != nil {
			parts := make([]string, 0, 3)
			if body.Error.Code != "" {
				parts = append(parts, body.Error.Code)
			}
			if body.Error.Param != "" {
				parts = append(parts, "param="+body.Error.Param)
			}
			if body.Error.Message != "" {
				parts = append(parts, body.Error.Message)
			}
			if len(parts) > 0 {
				return truncateString(strings.Join(parts, ": "), 500)
			}
		}
		if strings.TrimSpace(body.Detail) != "" {
			return truncateString(strings.TrimSpace(body.Detail), 500)
		}
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return "no response body"
	}
	return truncateString(text, 500)
}

func truncateString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// ---- base URL and official endpoint checks ----

func IsChatGPTBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	if u.Port() != "" && u.Port() != "443" {
		return false
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !strings.EqualFold(u.Hostname(), "api.openai.com") {
		return false
	}
	return strings.TrimRight(u.Path, "/") == "/v1"
}

func normalizeChatGPTBaseURL(raw string) string {
	b := strings.TrimSpace(raw)
	if b == "" {
		return DefaultChatGPTBaseURL
	}
	b = strings.TrimRight(b, "/ ")
	b = strings.TrimSuffix(b, "/responses")
	b = strings.TrimSuffix(b, "/models")
	b = strings.TrimRight(b, "/ ")
	if b == "" {
		return DefaultChatGPTBaseURL
	}
	return b
}

// ---- OAuth transport for Responses requests ----

type chatGPTAuthTransport struct {
	base       http.RoundTripper
	store      *chatGPTAuthStore
	authClient *http.Client
}

func (t chatGPTAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rawBody, bodyErr := siwcRequestBody(req)
	if bodyErr != nil {
		return nil, bodyErr
	}
	token, _, err := t.store.credentials(req.Context(), t.authClient)
	if err != nil {
		return nil, err
	}
	resp, err := t.send(req, rawBody, token)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	fallback, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()
	restore := func() *http.Response {
		resp.Body = io.NopCloser(bytes.NewReader(fallback))
		resp.ContentLength = int64(len(fallback))
		return resp
	}
	if readErr != nil {
		return restore(), nil
	}
	newToken, _, rerr := t.store.forceRefresh(req.Context(), t.authClient, token)
	if rerr != nil || newToken == "" || newToken == token {
		return restore(), nil
	}
	resp2, err2 := t.send(req, rawBody, newToken)
	if err2 != nil {
		return restore(), nil
	}
	return resp2, nil
}

func (t chatGPTAuthTransport) send(req *http.Request, rawBody, token string) (*http.Response, error) {
	out := req.Clone(req.Context())
	if req.Body != nil {
		buf := []byte(rawBody)
		out.Body = io.NopCloser(bytes.NewReader(buf))
		out.ContentLength = int64(len(buf))
		out.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(buf)), nil
		}
	}
	out.Header = req.Header.Clone()
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	out.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(out)
}

func siwcRequestBody(req *http.Request) (string, error) {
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

func refuseChatGPTRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func siwcHTTPClient(client *http.Client) *http.Client {
	if client != nil {
		return client
	}
	return &http.Client{Timeout: siwcHTTPTimeout, CheckRedirect: refuseChatGPTRedirect}
}
