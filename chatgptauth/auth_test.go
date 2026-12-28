package chatgptauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// chatgptTestDB opens the test database that holds chatgpt_connections rows.
// AccessToken/RefreshToken are encrypted at rest (db/secrets.go), which needs
// a key: this process never ran the normal startup path that initializes
// one, so every save/load would otherwise fail with "key not initialized".
func chatgptTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	t.Setenv("ARTEX_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=") // 32 raw bytes, base64
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("init secrets: %v", err)
	}
	return d
}

// testManager creates a Manager on a connection id unique to this test, so
// parallel PG-backed tests never collide on the same row, and cleans the row
// up afterward.
func testManager(t *testing.T, d *db.DB, cb string) *Manager {
	t.Helper()
	id, err := NewConnectionID()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteChatGPTConnection(id) })
	m, err := newManager(d, cb, id, "")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func testJWT(t *testing.T, key *rsa.PrivateKey, audience, nonce string) string {
	t.Helper()
	h, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "test"})
	p, _ := json.Marshal(map[string]any{"iss": issuer, "aud": audience, "sub": "subject-1", "nonce": nonce, "email": "person@example.test", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
	s := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	digest := sha256.Sum256([]byte(s))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return s + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func assertIDTokenNotStored(t *testing.T, d *db.DB, connID, idToken string) {
	t.Helper()
	if idToken == "" {
		t.Fatal("no ID token was issued")
	}
	var row string
	if err := d.QueryRow(`SELECT row_to_json(c)::text FROM chatgpt_connections c WHERE id = $1`, connID).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row, idToken) {
		t.Fatal("ID token stored in chatgpt_connections")
	}
}

func TestSignInRefreshModelsAndDisconnect(t *testing.T) {
	d := chatgptTestDB(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	exp := big.NewInt(int64(key.PublicKey.E)).Bytes()
	var nonce, issuedIDToken string
	var tokenCalls, revocations atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kid": "test", "kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(exp)}}})
		case "/token":
			r.ParseForm()
			if r.Form.Get("resource") != resource || r.Form.Get("client_id") != "oaiapp_test" {
				t.Errorf("bad token request")
			}
			n := tokenCalls.Add(1)
			if n == 1 && (r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code_verifier") == "") {
				t.Errorf("bad code exchange")
			}
			if n == 2 && (r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "refresh-1") {
				t.Errorf("bad refresh")
			}
			issuedIDToken = testJWT(t, key, "oaiapp_test", nonce)
			json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("access-%d", n), "refresh_token": fmt.Sprintf("refresh-%d", n), "id_token": issuedIDToken, "expires_in": 3600, "scope": "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"})
		case "/models":
			if r.Header.Get("Authorization") != "Bearer access-2" {
				t.Errorf("model request missing refreshed token")
			}
			json.NewEncoder(w).Encode(map[string]any{"models": []any{map[string]any{"slug": "model-a", "display_name": "Model A", "visibility": "list"}, map[string]any{"slug": "hidden", "visibility": "hidden"}}})
		case "/revoke":
			r.ParseForm()
			if r.Form.Get("token") != "refresh-2" {
				t.Errorf("wrong token revoked")
			}
			revocations.Add(1)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	m := testManager(t, d, "http://127.0.0.1:8787/auth/callback")
	m.tokenURL = server.URL + "/token"
	m.jwksURL = server.URL + "/keys"
	m.modelsURL = server.URL + "/models"
	m.revokeURL = server.URL + "/revoke"
	link, err := m.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for _, k := range []string{"state", "nonce", "code_challenge", "ext_agent_host_id", "redirect_uri"} {
		if q.Get(k) == "" {
			t.Errorf("missing OAuth field %s", k)
		}
	}
	if q.Get("client_id") != "dynamic_agent_client" || q.Get("resource") != resource {
		t.Fatal("wrong OAuth registration")
	}
	if q.Get("agent_name_hint") != "QD Cyber" {
		t.Fatal("incorrect app name")
	}
	if err := m.Callback(context.Background(), url.Values{"state": {"bad"}, "code": {"code"}}); err != ErrInvalidCallback {
		t.Fatalf("bad state accepted: %v", err)
	}
	nonce = q.Get("nonce")
	if err := m.Callback(context.Background(), url.Values{"state": {q.Get("state")}, "code": {"code"}, "client_id": {"oaiapp_test"}}); err != nil {
		t.Fatal(err)
	}
	if s := m.Status(); !s.Connected || !s.Sharing || s.Email != "person@example.test" {
		t.Fatalf("bad status %+v", s)
	}
	stored, err := d.ChatGPTConnection(m.connID)
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.ClientID != "oaiapp_test" || stored.AccessToken == "" {
		t.Fatal("registration not saved")
	}
	assertIDTokenNotStored(t, d, m.connID, issuedIDToken)
	// Token() now reloads from the database before deciding whether to refresh
	// (so a cross-replica sign-in or refresh is picked up); mutating m.data
	// alone would be overwritten by that reload, so the near-expiry has to be
	// the row's own state.
	m.data.ExpiresAt = time.Now().Unix() + 1
	if err := d.SaveChatGPTConnection(&m.data); err != nil {
		t.Fatal(err)
	}
	tok, err := m.AccessToken(context.Background())
	if err != nil || tok != "access-2" {
		t.Fatalf("refresh: %q %v", tok, err)
	}
	assertIDTokenNotStored(t, d, m.connID, issuedIDToken)
	models, err := m.Models(context.Background())
	if err != nil || len(models) != 1 || models[0].DisplayName != "Model A" {
		t.Fatalf("models %+v %v", models, err)
	}
	if err := m.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.Status().Connected || revocations.Load() != 1 {
		t.Fatal("session not disconnected")
	}
	loaded, err := newManager(d, "http://127.0.0.1:8787/auth/callback", m.connID, "")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.data.HostID != m.data.HostID || loaded.data.ClientID != "oaiapp_test" || loaded.Status().Connected {
		t.Fatal("host or client registration not retained")
	}
	returning, err := loaded.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, err = url.Parse(returning)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("client_id") != "oaiapp_test" || u.Query().Get("agent_name_hint") != "" || u.Query().Get("id_token_hint") != "" {
		t.Fatal("unsafe returning authorization URL")
	}
}

func TestSignatureScopeAndCallbackValidation(t *testing.T) {
	d := chatgptTestDB(t)
	m := testManager(t, d, "http://127.0.0.1:8787/auth/callback")
	if m.Status().Connected {
		t.Fatal("new account connected")
	}
	if _, err := m.Token(context.Background()); err != ErrNotConnected {
		t.Fatalf("unexpected token error: %v", err)
	}
	// Token() and Status() now reload from the database first, so these
	// mutations must be persisted rather than left in memory only.
	m.data.AccessToken = "x"
	m.data.RefreshToken = "y"
	m.data.Scopes = []string{"openid"}
	if err := d.SaveChatGPTConnection(&m.data); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Token(context.Background()); err != ErrNoPlanPermission {
		t.Fatalf("scope ignored: %v", err)
	}
	m.data.Scopes = []string{requiredScope}
	if err := d.SaveChatGPTConnection(&m.data); err != nil {
		t.Fatal(err)
	}
	if m.Status().Sharing {
		t.Fatal("resource.invoke was not granted")
	}
	if _, err := New(d, "http://localhost:8787/auth/callback"); err == nil {
		t.Fatal("unsafe callback accepted")
	}
}

func TestOAuthRedirectNotFollowed(t *testing.T) {
	d := chatgptTestDB(t)
	var followed atomic.Bool
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Store(true) }))
	defer receiver.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, receiver.URL, http.StatusFound) }))
	defer redirect.Close()
	m := testManager(t, d, "http://127.0.0.1:8787/auth/callback")
	m.tokenURL = redirect.URL
	_, err := postForm(context.Background(), m.client, m.tokenURL, url.Values{"code": {"one-time-code"}})
	if err == nil || followed.Load() {
		t.Fatal("OAuth code was redirected")
	}
}
