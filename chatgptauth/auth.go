// Package chatgptauth implements the public-client Sign in with ChatGPT OSS flow.
// It does not provide a listener, persistent storage, or refresh synchronization.
package chatgptauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	Issuer                = "https://auth.openai.com"
	AuthorizationEndpoint = Issuer + "/api/accounts/authorize"
	TokenEndpoint         = Issuer + "/api/accounts/oauth/token"
	JWKSURI               = Issuer + "/.well-known/jwks.json"
	Resource              = "https://api.openai.com/v1"
	DirectScope           = "chatgpt.tokens.use.direct"
	scopes                = "openid profile email offline_access resource.invoke " + DirectScope
	dynamicClient         = "dynamic_agent_client"
)

var (
	ErrAttempt       = errors.New("invalid, expired, or consumed authorization attempt")
	ErrCallback      = errors.New("invalid authorization callback")
	ErrAuthorization = errors.New("authorization failed")
	ErrToken         = errors.New("token request failed")
	ErrInvalidGrant  = errors.New("token grant is invalid; reauthorize")
	ErrIdentity      = errors.New("ID token validation failed")
	ErrScope         = errors.New("required ChatGPT plan scope was not granted")
)

// Config endpoints must be trusted; overrides exist for tests and alternate issuers.
// HTTPClient must use a trusted transport. Redirects are refused for token and JWKS requests.
type Config struct {
	Issuer, AuthorizationEndpoint, TokenEndpoint, JWKSURI, Resource string
	HTTPClient                                                      *http.Client
}
type Client struct {
	issuer, authorization, token, jwks, resource string
	http                                         *http.Client
}

func NewClient(c Config) *Client {
	if c.Issuer == "" {
		c.Issuer = Issuer
	}
	if c.AuthorizationEndpoint == "" {
		c.AuthorizationEndpoint = AuthorizationEndpoint
	}
	if c.TokenEndpoint == "" {
		c.TokenEndpoint = TokenEndpoint
	}
	if c.JWKSURI == "" {
		c.JWKSURI = JWKSURI
	}
	if c.Resource == "" {
		c.Resource = Resource
	}
	h := http.Client{Timeout: 30 * time.Second}
	if c.HTTPClient != nil {
		h = *c.HTTPClient
	}
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{c.Issuer, c.AuthorizationEndpoint, c.TokenEndpoint, c.JWKSURI, c.Resource, &h}
}

// Options select a new registration (empty ClientID) or an existing account.
// For reauthorization ExpectedSubject must be the selected account's verified subject.
// Hints must belong to that account; host ID must be stable for the host.
// RetryRegistration is only for a newly issued client whose first exchange failed;
// it cannot carry account hints or an expected subject. Do not use it to replace an account.
// RequestConsent requests consent again for an existing verified account.
type Options struct {
	HostID, AgentName, RedirectURI, ClientID, ExpectedSubject, IDTokenHint, LoginHint string
	RetryRegistration                                                                 bool
	RequestConsent                                                                    bool
}
type Attempt struct {
	mu                                                  sync.Mutex
	used                                                bool
	state, nonce, verifier, redirect, clientID, subject string
	expires                                             time.Time
}

func randomString() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func validRedirect(s string) bool {
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Path != "/auth/callback" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	p, e := strconv.Atoi(u.Port())
	return e == nil && p > 0 && p <= 65535 && u.Host == "127.0.0.1:"+strconv.Itoa(p)
}

// Start creates a ten-minute, one-use attempt and its authorization URL. Start the
// caller-owned loopback listener before opening the URL. Do not log the URL.
func (c *Client) Start(o Options) (string, *Attempt, error) {
	if o.RequestConsent && (o.ClientID == "" || o.ExpectedSubject == "" || o.RetryRegistration) {
		return "", nil, ErrAttempt
	}
	if !validRedirect(o.RedirectURI) || strings.TrimSpace(o.HostID) == "" || (o.ClientID == "" && (strings.TrimSpace(o.AgentName) == "" || o.ExpectedSubject != "" || o.IDTokenHint != "" || o.LoginHint != "" || o.RetryRegistration)) || (o.ClientID != "" && (o.ClientID == dynamicClient || (o.ExpectedSubject == "" && !o.RetryRegistration) || (o.RetryRegistration && (o.ExpectedSubject != "" || o.IDTokenHint != "" || o.LoginHint != "")))) {
		return "", nil, ErrAttempt
	}
	state, e := randomString()
	if e != nil {
		return "", nil, ErrAttempt
	}
	nonce, e := randomString()
	if e != nil {
		return "", nil, ErrAttempt
	}
	verifier, e := randomString()
	if e != nil {
		return "", nil, ErrAttempt
	}
	a := &Attempt{state: state, nonce: nonce, verifier: verifier, redirect: o.RedirectURI, clientID: o.ClientID, subject: o.ExpectedSubject, expires: time.Now().Add(10 * time.Minute)}
	u, e := url.Parse(c.authorization)
	if e != nil || u.Scheme == "" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", nil, ErrAttempt
	}
	id := o.ClientID
	if id == "" {
		id = dynamicClient
	}
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {id}, "ext_agent_host_id": {o.HostID}, "response_type": {"code"}, "redirect_uri": {o.RedirectURI}, "scope": {scopes}, "resource": {c.resource}, "state": {state}, "nonce": {nonce}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	if o.RequestConsent {
		q.Set("prompt", "consent")
	}
	if o.ClientID == "" {
		q.Set("agent_name_hint", o.AgentName)
	} else {
		if o.IDTokenHint != "" {
			q.Set("id_token_hint", o.IDTokenHint)
		}
		if o.LoginHint != "" {
			q.Set("login_hint", o.LoginHint)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), a, nil
}

// Tokens contain secrets; store securely and do not log or format them.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
}

// Identity contains only claims verified from the signed ID token.
type Identity struct {
	Issuer, Subject, Email, Name, SessionID string
	EmailVerified                           bool
}
type Result struct {
	ClientID string
	Tokens   Tokens
	Identity Identity
}

func one(q url.Values, k string) string {
	if len(q[k]) != 1 {
		return ""
	}
	return q.Get(k)
}

// Complete consumes a exactly once even on failure. The callback is the full URL.
// Result.ClientID is populated after a valid callback, including on exchange failure,
// so the caller can retain a newly issued ID and retry with a fresh attempt.
// ErrScope returns verified Identity and Tokens for a disabled account. The
// caller must not use these tokens for inference without the required scope.
func (c *Client) Complete(ctx context.Context, a *Attempt, callback string) (Result, error) {
	var out Result
	if a == nil {
		return out, ErrAttempt
	}
	a.mu.Lock()
	if a.used {
		a.mu.Unlock()
		return out, ErrAttempt
	}
	a.used = true
	state, nonce, verifier, redirect, id, subject, expiry := a.state, a.nonce, a.verifier, a.redirect, a.clientID, a.subject, a.expires
	a.state = ""
	a.nonce = ""
	a.verifier = ""
	a.mu.Unlock()
	if !time.Now().Before(expiry) {
		return out, ErrAttempt
	}
	u, e := url.Parse(callback)
	if e != nil || u.Fragment != "" {
		return out, ErrCallback
	}
	u.RawQuery = ""
	u.ForceQuery = false
	if u.String() != redirect {
		return out, ErrCallback
	}
	original, e := url.Parse(callback)
	if e != nil {
		return out, ErrCallback
	}
	q := original.Query()
	if issuers, ok := q["iss"]; ok && (len(issuers) != 1 || issuers[0] != c.issuer) {
		return out, ErrCallback
	}
	got := one(q, "state")
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(state)) != 1 {
		return out, ErrCallback
	}
	if _, ok := q["error"]; ok {
		return out, ErrAuthorization
	}
	code := one(q, "code")
	if code == "" {
		return out, ErrCallback
	}
	returned := one(q, "client_id")
	if id == "" {
		if returned == "" || returned == dynamicClient {
			return out, ErrCallback
		}
		id = returned
	} else if len(q["client_id"]) > 0 && returned != id {
		return out, ErrCallback
	}
	out.ClientID = id
	t, e := c.tokenRequest(ctx, url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect}, "resource": {c.resource}})
	if e != nil {
		return out, e
	}
	if t.IDToken == "" {
		return out, ErrToken
	}
	identity, e := c.verify(ctx, t.IDToken, id, nonce)
	if e != nil {
		return out, ErrIdentity
	}
	if subject != "" && identity.Subject != subject {
		return out, ErrIdentity
	}
	out.Identity = identity
	if !hasScope(t.Scope, DirectScope) {
		out.Tokens = t
		return out, ErrScope
	}
	if t.AccessToken == "" {
		return out, ErrToken
	}
	out.Tokens = t
	return out, nil
}
func hasScope(s, want string) bool {
	for _, v := range strings.Fields(s) {
		if v == want {
			return true
		}
	}
	return false
}
func (c *Client) tokenRequest(ctx context.Context, form url.Values) (Tokens, error) {
	var t Tokens
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.token, strings.NewReader(form.Encode()))
	if e != nil {
		return t, ErrToken
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, e := c.http.Do(req)
	if e != nil {
		return t, ErrToken
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if e != nil {
		return t, ErrToken
	}
	if resp.StatusCode != http.StatusOK {
		var x struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &x) == nil && x.Error == "invalid_grant" {
			return t, ErrInvalidGrant
		}
		return t, ErrToken
	}
	if json.Unmarshal(b, &t) != nil {
		return Tokens{}, ErrToken
	}
	return t, nil
}

// Refresh exchanges a refresh token for its replacement. Serialize refreshes per
// account and atomically persist rotated credentials. An omitted refresh token or
// scope means retain the previous value. Invalid grants require reauthorization.
func (c *Client) Refresh(ctx context.Context, clientID string, previous Tokens) (Tokens, error) {
	if clientID == "" || clientID == dynamicClient || previous.RefreshToken == "" || !hasScope(previous.Scope, DirectScope) {
		return Tokens{}, ErrToken
	}
	t, e := c.tokenRequest(ctx, url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {previous.RefreshToken}, "resource": {c.resource}})
	if e != nil {
		return Tokens{}, e
	}
	if t.AccessToken == "" {
		return Tokens{}, ErrToken
	}
	if t.RefreshToken == "" {
		t.RefreshToken = previous.RefreshToken
	}
	if t.Scope == "" {
		t.Scope = previous.Scope
	}
	if t.TokenType == "" {
		t.TokenType = previous.TokenType
	}
	if !hasScope(t.Scope, DirectScope) {
		return Tokens{}, ErrScope
	}
	if t.IDToken == "" {
		t.IDToken = previous.IDToken
	}
	return t, nil
}
func (c *Client) verify(ctx context.Context, raw, clientID, nonce string) (Identity, error) {
	ctx = oidc.ClientContext(ctx, c.http)
	keys := oidc.NewRemoteKeySet(ctx, c.jwks)
	verifier := oidc.NewVerifier(c.issuer, keys, &oidc.Config{ClientID: clientID, SupportedSigningAlgs: []string{oidc.RS256}})
	tok, e := verifier.Verify(ctx, raw)
	if e != nil {
		return Identity{}, ErrIdentity
	}
	var claims struct {
		Nonce         string          `json:"nonce"`
		Iat           *int64          `json:"iat"`
		Email         string          `json:"email"`
		EmailVerified bool            `json:"email_verified"`
		Name          string          `json:"name"`
		SID           *string         `json:"sid"`
		Azp           string          `json:"azp"`
		Audience      json.RawMessage `json:"aud"`
	}
	if tok.Claims(&claims) != nil || claims.Iat == nil || tok.Subject == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 || claims.Nonce == "" || (claims.SID != nil && strings.TrimSpace(*claims.SID) == "") {
		return Identity{}, ErrIdentity
	}
	var aud []string
	if json.Unmarshal(claims.Audience, &aud) == nil && len(aud) > 1 && claims.Azp != clientID {
		return Identity{}, ErrIdentity
	}
	if claims.Azp != "" && claims.Azp != clientID {
		return Identity{}, ErrIdentity
	}
	sid := ""
	if claims.SID != nil {
		sid = *claims.SID
	}
	return Identity{tok.Issuer, tok.Subject, claims.Email, claims.Name, sid, claims.EmailVerified}, nil
}
