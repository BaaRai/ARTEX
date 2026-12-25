// Package chatgptauth manages user-authorized Sign in with ChatGPT connections.
// It persists credentials in Postgres (db.ChatGPTConnection), encrypted at
// rest like every other secret ARTEX stores, and uses only OpenAI's public
// OAuth endpoints.
package chatgptauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	issuer        = "https://auth.openai.com"
	resource      = "https://api.openai.com/v1"
	requiredScope = "chatgpt.tokens.use.direct"
	// legacyFileName is where the single-account version of this package kept
	// its one credential record, before connections moved into Postgres.
	legacyFileName = "chatgpt-auth.json"
)

// legacyRecord mirrors the pre-migration on-disk JSON shape, read once to
// seed the "default" connection's row the first time this version starts.
type legacyRecord struct {
	HostID       string   `json:"host_id"`
	ClientID     string   `json:"client_id,omitempty"`
	Subject      string   `json:"subject,omitempty"`
	Email        string   `json:"email,omitempty"`
	IDToken      string   `json:"id_token,omitempty"`
	AccessToken  string   `json:"access_token,omitempty"`
	RefreshToken string   `json:"refresh_token,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	ExpiresAt    int64    `json:"expires_at,omitempty"`
}

// loadLegacyFile reads the old single-file credential record, if the
// installation still has one on disk. A missing file is not an error.
func loadLegacyFile(legacyDir string) (*legacyRecord, error) {
	if legacyDir == "" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(legacyDir, legacyFileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec legacyRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, errors.New("invalid legacy chatgpt credential file")
	}
	return &rec, nil
}

var (
	ErrNotConnected     = errors.New("chatgpt account is not connected")
	ErrNoPlanPermission = errors.New("chatgpt plan usage was not authorized")
	ErrInvalidCallback  = errors.New("invalid chatgpt authorization callback")
)

type Status struct {
	Connected bool   `json:"connected"`
	Sharing   bool   `json:"sharing"`
	Email     string `json:"email,omitempty"`
	Plan      string `json:"plan,omitempty"`
}

type Model struct {
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
}

type pending struct {
	state, nonce, verifier, clientID string
	created                          time.Time
}

type Manager struct {
	mu                                                    sync.Mutex
	store                                                 *db.DB
	connID                                                string
	callback                                              string
	data                                                  db.ChatGPTConnection
	waiting                                               *pending
	client                                                *http.Client
	authorizeURL, tokenURL, jwksURL, revokeURL, modelsURL string
}

// New loads or creates the "default" connection: the one every install had
// before per-profile connections existed. callbackURL must be the loopback
// URL registered for this locally hosted installation.
func New(store *db.DB, callbackURL string) (*Manager, error) {
	return newManager(store, callbackURL, "default", "")
}

// newManager is New with the connection id and the legacy single-file
// credential directory broken out, so a Registry can give each named
// connection its own row while sharing every other rule. legacyDir is
// checked only when the connection has no row yet, and only matters for
// "default": installations upgrading from the single-account, file-backed
// version of this package.
func newManager(store *db.DB, callbackURL, connID, legacyDir string) (*Manager, error) {
	if callbackURL != "http://127.0.0.1:8787/auth/callback" {
		return nil, errors.New("invalid chatgpt callback URL")
	}
	if store == nil {
		return nil, errors.New("database required")
	}
	m := &Manager{store: store, connID: connID, callback: callbackURL, client: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		authorizeURL: issuer + "/api/accounts/authorize", tokenURL: issuer + "/api/accounts/oauth/token",
		jwksURL: issuer + "/.well-known/jwks.json", revokeURL: issuer + "/api/accounts/oauth/revoke",
		modelsURL: resource + "/models"}
	ctx := context.Background()
	rec, err := store.ChatGPTConnectionContext(ctx, connID)
	if err != nil {
		return nil, err
	}
	if rec != nil {
		m.data = *rec
	}
	// Migrate the legacy file exactly once per connection, tracked by the
	// durable LegacyMigrated marker rather than by empty tokens: a real
	// Disconnect also leaves tokens empty, and must never re-import the old
	// file and restore a session the user explicitly revoked.
	if rec == nil || !rec.LegacyMigrated {
		if rec == nil {
			m.data = db.ChatGPTConnection{ID: connID}
		}
		if legacy, err := loadLegacyFile(legacyDir); err != nil {
			return nil, err
		} else if legacy != nil {
			m.data.HostID = legacy.HostID
			m.data.ClientID = legacy.ClientID
			m.data.Subject = legacy.Subject
			m.data.Email = legacy.Email
			m.data.IDToken = legacy.IDToken
			m.data.AccessToken = legacy.AccessToken
			m.data.RefreshToken = legacy.RefreshToken
			m.data.Scopes = legacy.Scopes
			m.data.ExpiresAt = legacy.ExpiresAt
		}
		m.data.LegacyMigrated = true
		if err := m.saveLocked(ctx); err != nil {
			if errors.Is(err, db.ErrChatGPTConnectionStale) {
				if rerr := m.reloadLocked(ctx); rerr != nil {
					return nil, rerr
				}
			} else {
				return nil, fmt.Errorf("migrate legacy chatgpt credential file: %w", err)
			}
		}
	}
	if m.data.HostID == "" {
		id, err := random(16)
		if err != nil {
			return nil, err
		}
		// RFC 4122 UUIDv4, generated once per connection.
		u, _ := base64.RawURLEncoding.DecodeString(id)
		u[6] = (u[6] & 0x0f) | 0x40
		u[8] = (u[8] & 0x3f) | 0x80
		m.data.HostID = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
		if err := m.saveLocked(ctx); err != nil {
			if errors.Is(err, db.ErrChatGPTConnectionStale) {
				if rerr := m.reloadLocked(ctx); rerr != nil {
					return nil, rerr
				}
			} else {
				return nil, err
			}
		}
	}
	return m, nil
}

func random(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func scopesContain(scopes []string, name string) bool {
	for _, s := range scopes {
		if s == name {
			return true
		}
	}
	return false
}

// saveLocked persists m.data, retrying a handful of times on a plain
// (non-stale) database error: once OpenAI has handed over a token, losing it
// to a transient save failure would strand it only in memory, gone on the
// next restart or request served by a different replica. A conflict with
// another replica's own save (db.ErrChatGPTConnectionStale) is returned
// immediately — retrying the same write would not resolve it; the caller
// must reloadLocked and decide how to proceed against the fresher row.
func (m *Manager) saveLocked(ctx context.Context) error {
	m.data.ID = m.connID
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		err = m.store.SaveChatGPTConnectionContext(ctx, &m.data)
		if err == nil || errors.Is(err, db.ErrChatGPTConnectionStale) {
			return err
		}
		if attempt < 2 {
			time.Sleep(time.Duration(200*(attempt+1)) * time.Millisecond)
		}
	}
	return err
}

// reloadLocked replaces m.data with the connection's current row, so a read
// (Status, Token) reflects what another replica saved, and a conflicted write
// can be retried against the state that beat it. A connection that no longer
// has a row (never happens outside tests; see db.DeleteChatGPTConnection)
// leaves m.data as is.
func (m *Manager) reloadLocked(ctx context.Context) error {
	fresh, err := m.store.ChatGPTConnectionContext(ctx, m.connID)
	if err != nil {
		return err
	}
	if fresh != nil {
		m.data = *fresh
	}
	return nil
}

func (m *Manager) Start(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	state, err := random(32)
	if err != nil {
		return "", err
	}
	nonce, err := random(32)
	if err != nil {
		return "", err
	}
	verifier, err := random(48)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	clientID := m.data.ClientID
	if clientID == "" {
		clientID = "dynamic_agent_client"
	}
	m.waiting = &pending{state: state, nonce: nonce, verifier: verifier, clientID: clientID, created: time.Now()}
	u, _ := url.Parse(m.authorizeURL)
	q := u.Query()
	q.Set("client_id", clientID)
	if clientID == "dynamic_agent_client" {
		q.Set("agent_name_hint", "QD Cyber")
	}
	q.Set("ext_agent_host_id", m.data.HostID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", m.callback)
	q.Set("scope", "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct")
	q.Set("resource", resource)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge_method", "S256")
	h := sha256.Sum256([]byte(verifier))
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(h[:]))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Reload before answering: this process's cached copy may be stale if
	// another replica signed in, refreshed, or disconnected since it was last
	// read. A reload failure falls back to the cached copy rather than
	// reporting disconnected on a transient database hiccup.
	_ = m.reloadLocked(context.Background())
	connected := m.data.AccessToken != "" && m.data.RefreshToken != ""
	return Status{Connected: connected, Sharing: connected && scopesContain(m.data.Scopes, requiredScope) && scopesContain(m.data.Scopes, "resource.invoke"), Email: m.data.Email}
}

func postForm(ctx context.Context, c *http.Client, endpoint string, body url.Values) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("chatgpt authorization failed with HTTP %d", resp.StatusCode)
	}
	return b, nil
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

func parseToken(b []byte) (tokenResponse, error) {
	var t tokenResponse
	if err := json.Unmarshal(b, &t); err != nil {
		return t, err
	}
	if t.AccessToken == "" || t.RefreshToken == "" || t.ExpiresIn <= 0 || t.ExpiresIn > 86400 {
		return t, errors.New("incomplete chatgpt token response")
	}
	return t, nil
}

func (m *Manager) Callback(ctx context.Context, values url.Values) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.waiting
	if p == nil || time.Since(p.created) > 10*time.Minute || values.Get("state") != p.state {
		return ErrInvalidCallback
	}
	m.waiting = nil
	if values.Get("error") != "" {
		return errors.New("chatgpt authorization was declined")
	}
	code := values.Get("code")
	clientID := p.clientID
	if clientID == "dynamic_agent_client" {
		clientID = values.Get("client_id")
		if !strings.HasPrefix(clientID, "oaiapp_") {
			return ErrInvalidCallback
		}
		// Preserve the registration even if one-time code exchange fails.
		m.data.ClientID = clientID
		if err := m.saveLocked(ctx); err != nil {
			if errors.Is(err, db.ErrChatGPTConnectionStale) {
				_ = m.reloadLocked(ctx)
				return errors.New("chatgpt connection changed while signing in; try again")
			}
			return err
		}
	} else if got := values.Get("client_id"); got != "" && got != clientID {
		return ErrInvalidCallback
	}
	if code == "" {
		return ErrInvalidCallback
	}
	body := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code}, "code_verifier": {p.verifier}, "redirect_uri": {m.callback}, "resource": {resource}}
	b, err := postForm(ctx, m.client, m.tokenURL, body)
	if err != nil {
		return err
	}
	t, err := parseToken(b)
	if err != nil {
		return err
	}
	claims, err := m.validateIDToken(ctx, t.IDToken, clientID, p.nonce)
	if err != nil {
		return err
	}
	if m.data.Subject != "" && m.data.Subject != claims.Subject {
		return errors.New("chatgpt account identity changed")
	}
	m.data.Subject = claims.Subject
	m.data.Email = claims.Email
	m.data.IDToken = t.IDToken
	m.data.AccessToken = t.AccessToken
	m.data.RefreshToken = t.RefreshToken
	m.data.ExpiresAt = time.Now().Add(time.Duration(t.ExpiresIn) * time.Second).Unix()
	m.data.Scopes = strings.Fields(t.Scope)
	if err := m.saveLocked(ctx); err != nil {
		if errors.Is(err, db.ErrChatGPTConnectionStale) {
			_ = m.reloadLocked(ctx)
			return errors.New("chatgpt connection changed while signing in; try again")
		}
		return err
	}
	return nil
}

func (m *Manager) Token(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Reload first: another replica's refresh (or disconnect) since this
	// process last read the row may already have what's needed, or mean a
	// refresh here would only race that replica's own save. A reload failure
	// falls back to the in-memory copy; its own expiry check below still
	// catches a token that is actually stale.
	_ = m.reloadLocked(ctx)
	if m.data.RefreshToken == "" || m.data.AccessToken == "" {
		return "", ErrNotConnected
	}
	if !scopesContain(m.data.Scopes, requiredScope) || !scopesContain(m.data.Scopes, "resource.invoke") {
		return "", ErrNoPlanPermission
	}
	if time.Until(time.Unix(m.data.ExpiresAt, 0)) > 5*time.Minute {
		return m.data.AccessToken, nil
	}
	body := url.Values{"grant_type": {"refresh_token"}, "client_id": {m.data.ClientID}, "refresh_token": {m.data.RefreshToken}, "resource": {resource}}
	b, err := postForm(ctx, m.client, m.tokenURL, body)
	if err != nil {
		return "", err
	}
	t, err := parseToken(b)
	if err != nil {
		return "", err
	}
	if t.Scope != "" {
		m.data.Scopes = strings.Fields(t.Scope)
	}
	if !scopesContain(m.data.Scopes, requiredScope) || !scopesContain(m.data.Scopes, "resource.invoke") {
		return "", ErrNoPlanPermission
	}
	m.data.AccessToken = t.AccessToken
	m.data.RefreshToken = t.RefreshToken
	if t.IDToken != "" {
		m.data.IDToken = t.IDToken
	}
	m.data.ExpiresAt = time.Now().Add(time.Duration(t.ExpiresIn) * time.Second).Unix()
	if err := m.saveLocked(ctx); err != nil {
		if !errors.Is(err, db.ErrChatGPTConnectionStale) {
			return "", err
		}
		// Another replica saved first (its own refresh or a disconnect). Our
		// freshly exchanged tokens above are discarded rather than clobbering
		// that write; use its state if it is still usable, otherwise ask the
		// caller to retry so the next Token() call reloads and decides again.
		if rerr := m.reloadLocked(ctx); rerr != nil {
			return "", rerr
		}
		if m.data.RefreshToken != "" && m.data.AccessToken != "" && time.Until(time.Unix(m.data.ExpiresAt, 0)) > 0 {
			return m.data.AccessToken, nil
		}
		return "", errors.New("chatgpt connection changed; retry the request")
	}
	return t.AccessToken, nil
}

func (m *Manager) Disconnect(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = m.reloadLocked(ctx)
	var revokeErr error
	if m.data.RefreshToken != "" {
		_, revokeErr = postForm(ctx, m.client, m.revokeURL, url.Values{"token": {m.data.RefreshToken}, "token_type_hint": {"refresh_token"}, "client_id": {m.data.ClientID}})
	}
	m.data.AccessToken = ""
	m.data.RefreshToken = ""
	m.data.IDToken = ""
	m.data.ExpiresAt = 0
	m.data.Scopes = nil
	if err := m.saveLocked(ctx); err != nil {
		if !errors.Is(err, db.ErrChatGPTConnectionStale) {
			return err
		}
		// Someone else changed the row between our reload and our clear (e.g.
		// a concurrent sign-in). Disconnecting must still win: reload once
		// more and clear again on top of whatever that write left behind.
		if rerr := m.reloadLocked(ctx); rerr != nil {
			return rerr
		}
		m.data.AccessToken = ""
		m.data.RefreshToken = ""
		m.data.IDToken = ""
		m.data.ExpiresAt = 0
		m.data.Scopes = nil
		if err := m.saveLocked(ctx); err != nil {
			return err
		}
	}
	return revokeErr
}

func (m *Manager) Models(ctx context.Context) ([]Model, error) {
	tok, err := m.Token(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.modelsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("chatgpt model catalog unavailable (HTTP %d)", resp.StatusCode)
	}
	var body struct {
		Models []struct {
			Slug        string `json:"slug"`
			DisplayName string `json:"display_name"`
			Visibility  string `json:"visibility"`
		} `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&body); err != nil {
		return nil, err
	}
	out := make([]Model, 0, len(body.Models))
	for _, model := range body.Models {
		if model.Visibility == "list" && model.Slug != "" {
			out = append(out, Model{model.Slug, model.DisplayName})
		}
	}
	return out, nil
}
