package chatgptauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func jwt(t *testing.T, k *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "one"})
	p, _ := json.Marshal(claims)
	s := b64(h) + "." + b64(p)
	d := sha256.Sum256([]byte(s))
	sig, e := rsa.SignPKCS1v15(rand.Reader, k, 0, d[:])
	_ = sig
	_ = e
	// crypto.SHA256 must identify the digest in PKCS#1's DigestInfo.
	sig, e = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
	if e != nil {
		t.Fatal(e)
	}
	return s + "." + b64(sig)
}

func TestFlow(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	var nonce, mode string
	var calls int
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "one", "use": "sig", "alg": "RS256", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
		case "/token":
			calls++
			r.ParseForm()
			if r.Form.Get("client_id") != "issued" || r.Form.Get("resource") != Resource {
				t.Error("incorrect token form")
			}
			if r.Form.Get("grant_type") == "refresh_token" {
				json.NewEncoder(w).Encode(map[string]any{"access_token": "rotated", "refresh_token": "new"})
				return
			}
			if r.Form.Get("code_verifier") == "" || r.Form.Get("redirect_uri") != "http://127.0.0.1:1455/auth/callback" {
				t.Error("missing exchange binding")
			}
			claims := map[string]any{"iss": srv.URL, "aud": "issued", "sub": "subject", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": nonce}
			switch mode {
			case "nonce", "invalid_and_scope":
				claims["nonce"] = "wrong"
			case "issuer":
				claims["iss"] = "wrong"
			case "aud":
				claims["aud"] = "wrong"
			case "expired":
				claims["exp"] = time.Now().Add(-time.Hour).Unix()
			}
			id := jwt(t, key, claims)
			if mode == "signature" {
				id = id[:len(id)-8] + "AAAAAAAA"
			}
			scope := DirectScope
			if mode == "scope" || mode == "invalid_and_scope" || mode == "scope_no_access" {
				scope = "openid"
			}
			access := "access"
			if mode == "scope_no_access" {
				access = ""
			}
			json.NewEncoder(w).Encode(map[string]any{"id_token": id, "access_token": access, "refresh_token": "refresh", "scope": scope})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := NewClient(Config{Issuer: srv.URL, AuthorizationEndpoint: srv.URL + "/authorize", TokenEndpoint: srv.URL + "/token", JWKSURI: srv.URL + "/keys", HTTPClient: srv.Client()})
	for _, m := range []string{"ok", "nonce", "issuer", "aud", "expired", "signature", "scope", "scope_no_access", "invalid_and_scope"} {
		t.Run(m, func(t *testing.T) {
			mode = m
			aurl, a, e := c.Start(Options{HostID: "urn:uuid:host", AgentName: "My App", RedirectURI: "http://127.0.0.1:1455/auth/callback"})
			if e != nil {
				t.Fatal(e)
			}
			u, _ := url.Parse(aurl)
			q := u.Query()
			nonce = q.Get("nonce")
			if q.Get("client_id") != dynamicClient || q.Get("agent_name_hint") != "My App" || q.Get("code_challenge_method") != "S256" {
				t.Fatal("bad authorization")
			}
			sum := sha256.Sum256([]byte(a.verifier))
			if q.Get("code_challenge") != b64(sum[:]) {
				t.Fatal("bad PKCE")
			}
			cb := "http://127.0.0.1:1455/auth/callback?" + url.Values{"state": {q.Get("state")}, "client_id": {"issued"}, "code": {"code"}, "iss": {srv.URL}}.Encode()
			result, e := c.Complete(context.Background(), a, cb)
			if m == "ok" {
				if e != nil || result.Identity.Subject != "subject" {
					t.Fatalf("valid flow failed: %v", e)
				}
				refreshed, e := c.Refresh(context.Background(), "issued", result.Tokens)
				if e != nil || refreshed.RefreshToken != "new" || refreshed.Scope != DirectScope {
					t.Fatalf("refresh failed: %v", e)
				}
			} else if m == "scope" || m == "scope_no_access" {
				if e != ErrScope || result.ClientID != "issued" || result.Identity.Subject != "subject" || result.Tokens.IDToken == "" || hasScope(result.Tokens.Scope, DirectScope) {
					t.Fatalf("declined scope did not preserve verified identity safely: %v", e)
				}
			} else if e == nil || result.ClientID != "issued" || result.Tokens.AccessToken != "" || result.Identity.Subject != "" || (m == "invalid_and_scope" && e != ErrIdentity) {
				t.Fatalf("accepted invalid %s: %v", m, e)
			}
			if _, e = c.Complete(context.Background(), a, cb); e != ErrAttempt {
				t.Fatal("attempt reused")
			}
		})
	}
	before := calls
	for _, issuers := range [][]string{{"https://wrong.example"}, {srv.URL, srv.URL}} {
		aurl, attempt, err := c.Start(Options{HostID: "host", AgentName: "app", RedirectURI: "http://127.0.0.1:1455/auth/callback"})
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(aurl)
		callback := "http://127.0.0.1:1455/auth/callback?" + url.Values{"state": {u.Query().Get("state")}, "client_id": {"issued"}, "code": {"code"}, "iss": issuers}.Encode()
		if _, err := c.Complete(context.Background(), attempt, callback); err != ErrCallback || calls != before {
			t.Fatal("invalid callback issuer was exchanged")
		}
	}
	_, a, _ := c.Start(Options{HostID: "host", AgentName: "app", RedirectURI: "http://127.0.0.1:1455/auth/callback"})
	if _, e := c.Complete(context.Background(), a, "http://127.0.0.1:1455/auth/callback?state=wrong&code=x&client_id=issued"); e != ErrCallback || calls != before {
		t.Fatal("bad state was exchanged")
	}
	_, a, _ = c.Start(Options{HostID: "host", AgentName: "app", RedirectURI: "http://127.0.0.1:1455/auth/callback"})
	a.expires = time.Now().Add(-time.Second)
	if _, e := c.Complete(context.Background(), a, "http://127.0.0.1:1455/auth/callback"); e != ErrAttempt {
		t.Fatal("expired attempt accepted")
	}
	for _, uri := range []string{"http://localhost:1455/auth/callback", "http://127.0.0.1:1455/callback", "http://127.0.0.1/auth/callback", "http://127.0.0.1:1455/auth/callback?x=1"} {
		if _, _, e := c.Start(Options{HostID: "host", AgentName: "app", RedirectURI: uri}); e == nil {
			t.Fatal("invalid redirect accepted")
		}
	}
	_, aurlAttempt, e := c.Start(Options{HostID: "host", ClientID: "issued", ExpectedSubject: "subject", RedirectURI: "http://127.0.0.1:1455/auth/callback"})
	if e != nil || aurlAttempt == nil {
		t.Fatal("reauthorization failed")
	}
	consentURL, _, e := c.Start(Options{HostID: "host", ClientID: "issued", ExpectedSubject: "subject", RedirectURI: "http://127.0.0.1:1455/auth/callback", RequestConsent: true})
	if e != nil {
		t.Fatal("consent request rejected")
	}
	consentParsed, _ := url.Parse(consentURL)
	if consentParsed.Query().Get("prompt") != "consent" {
		t.Fatal("consent prompt missing")
	}
	if _, _, e := c.Start(Options{HostID: "host", AgentName: "app", RedirectURI: "http://127.0.0.1:1455/auth/callback", RequestConsent: true}); e == nil {
		t.Fatal("new registration accepted consent option")
	}
	base := Options{HostID: "host", ClientID: "issued", RedirectURI: "http://127.0.0.1:1455/auth/callback"}
	if _, _, e := c.Start(base); e == nil {
		t.Fatal("unbound client accepted without retry")
	}
	base.RetryRegistration = true
	base.RequestConsent = true
	if _, _, e := c.Start(base); e == nil {
		t.Fatal("retry accepted consent option")
	}
	base.RequestConsent = false
	first, _, e := c.Start(base)
	if e != nil {
		t.Fatal("retry rejected")
	}
	second, _, e := c.Start(base)
	if e != nil || first == second {
		t.Fatal("retry did not use fresh values")
	}
	u, _ := url.Parse(first)
	if u.Query().Get("client_id") != "issued" || u.Query().Has("agent_name_hint") {
		t.Fatal("invalid retry request")
	}
	base.LoginHint = "other@example.com"
	if _, _, e := c.Start(base); e == nil {
		t.Fatal("retry accepted account hint")
	}
}
func TestNoSecretInErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		w.Write([]byte(`{"error":"oops","error_description":"sensitive-refresh"}`))
	}))
	defer srv.Close()
	c := NewClient(Config{TokenEndpoint: srv.URL, HTTPClient: srv.Client()})
	_, e := c.Refresh(context.Background(), "issued", Tokens{RefreshToken: "sensitive-refresh", Scope: DirectScope})
	if e == nil || strings.Contains(e.Error(), "sensitive") {
		t.Fatal("unsafe error")
	}
}
