package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	errChatGPTRefreshTokenUnusable = errors.New("ChatGPT refresh token is no longer usable")
	errSIWCUnknownSigningKey       = errors.New("unknown OpenAI ID token signing key")
	errSIWCInvalidGrant            = errors.New("invalid_grant")
)

type siwcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	RevocationEndpoint    string `json:"revocation_endpoint"`
}

type siwcDiscoveryCache struct {
	doc     siwcDiscovery
	expires time.Time
}

type siwcJWKSCache struct {
	keys    map[string]*rsa.PublicKey
	expires time.Time
}

func normalizeSIWCIdentityIssuer(issuer string) string {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		return DefaultChatGPTIssuer
	}
	return strings.TrimRight(issuer, "/")
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func validateSIWCEndpoint(raw, issuerRaw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("invalid OpenAI discovery endpoint")
	}
	base, err := url.Parse(issuerRaw)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", errors.New("invalid OpenAI issuer")
	}
	if !strings.EqualFold(u.Scheme, base.Scheme) || !strings.EqualFold(u.Host, base.Host) {
		return "", errors.New("OpenAI discovery endpoint is not on the configured issuer origin")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(base.Hostname())) {
		return "", errors.New("OpenAI discovery endpoints must use https")
	}
	return u.String(), nil
}

func (s *chatGPTAuthStore) discoveryLocked(ctx context.Context, client *http.Client, issuer string) (*siwcDiscovery, error) {
	issuer = normalizeSIWCIdentityIssuer(issuer)
	if s.discoveries == nil {
		s.discoveries = map[string]siwcDiscoveryCache{}
	}
	if cached, ok := s.discoveries[issuer]; ok && time.Now().Before(cached.expires) {
		d := cached.doc
		return &d, nil
	}
	issuerURL, err := url.Parse(issuer)
	if err != nil || issuerURL.Scheme == "" || issuerURL.Host == "" {
		return nil, errors.New("invalid ChatGPT issuer")
	}
	if !strings.EqualFold(issuerURL.Scheme, "https") && !(strings.EqualFold(issuerURL.Scheme, "http") && isLoopbackHost(issuerURL.Hostname())) {
		return nil, errors.New("ChatGPT issuer must use https")
	}
	endpoint := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	hc := siwcHTTPClient(client)
	reqCtx, cancel := context.WithTimeout(ctx, siwcHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch ChatGPT OpenID configuration: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, siwcMaxBody))
	if err != nil {
		return nil, fmt.Errorf("read ChatGPT OpenID configuration: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ChatGPT OpenID configuration returned HTTP %d", resp.StatusCode)
	}
	var doc siwcDiscovery
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("ChatGPT OpenID configuration returned invalid JSON")
	}
	if strings.TrimRight(strings.TrimSpace(doc.Issuer), "/") != issuer {
		return nil, errors.New("ChatGPT OpenID configuration issuer mismatch")
	}
	doc.Issuer = issuer
	if doc.AuthorizationEndpoint, err = validateSIWCEndpoint(doc.AuthorizationEndpoint, issuer); err != nil {
		return nil, err
	}
	if doc.TokenEndpoint, err = validateSIWCEndpoint(doc.TokenEndpoint, issuer); err != nil {
		return nil, err
	}
	if doc.JWKSURI, err = validateSIWCEndpoint(doc.JWKSURI, issuer); err != nil {
		return nil, err
	}
	if strings.TrimSpace(doc.RevocationEndpoint) != "" {
		if doc.RevocationEndpoint, err = validateSIWCEndpoint(doc.RevocationEndpoint, issuer); err != nil {
			return nil, err
		}
	}
	s.discoveries[issuer] = siwcDiscoveryCache{doc: doc, expires: time.Now().Add(time.Hour)}
	return &doc, nil
}

func parseSIWCJWKS(raw []byte) (map[string]*rsa.PublicKey, error) {
	var doc struct {
		Keys []struct {
			KID string `json:"kid"`
			KTY string `json:"kty"`
			ALG string `json:"alg"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("invalid OpenAI JWKS response")
	}
	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		kid := strings.TrimSpace(k.KID)
		if kid == "" || k.KTY != "RSA" || (k.ALG != "" && k.ALG != "RS256") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if _, exists := keys[kid]; exists {
			return nil, errors.New("duplicate OpenAI signing key kid")
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nBytes) == 0 {
			return nil, errors.New("invalid OpenAI signing key modulus")
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
			return nil, errors.New("invalid OpenAI signing key exponent")
		}
		exponent := new(big.Int).SetBytes(eBytes).Int64()
		modulus := new(big.Int).SetBytes(nBytes)
		if modulus.BitLen() < 2048 || exponent < 3 || exponent > 2147483647 || exponent%2 == 0 {
			return nil, errors.New("invalid OpenAI RSA signing key")
		}
		keys[kid] = &rsa.PublicKey{N: modulus, E: int(exponent)}
	}
	if len(keys) == 0 {
		return nil, errors.New("OpenAI JWKS contained no usable RS256 signing keys")
	}
	return keys, nil
}

func (s *chatGPTAuthStore) jwksLocked(ctx context.Context, client *http.Client, uri string, force bool) (map[string]*rsa.PublicKey, error) {
	if s.jwks == nil {
		s.jwks = map[string]siwcJWKSCache{}
	}
	if !force {
		if cached, ok := s.jwks[uri]; ok && time.Now().Before(cached.expires) {
			return cached.keys, nil
		}
	}
	hc := siwcHTTPClient(client)
	reqCtx, cancel := context.WithTimeout(ctx, siwcHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch OpenAI JWKS: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, siwcMaxBody))
	if err != nil {
		return nil, fmt.Errorf("read OpenAI JWKS: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OpenAI JWKS returned HTTP %d", resp.StatusCode)
	}
	keys, err := parseSIWCJWKS(raw)
	if err != nil {
		return nil, err
	}
	s.jwks[uri] = siwcJWKSCache{keys: keys, expires: time.Now().Add(time.Hour)}
	return keys, nil
}

// verifyIDTokenLocked validates signature, issuer, audience, expiry, issued-at,
// required subject, nonce, and optional sid. Verification failures return a
// generic error so diagnostics or token material never reach callers.
func (s *chatGPTAuthStore) verifyIDTokenLocked(ctx context.Context, client *http.Client, d *siwcDiscovery, clientID, rawToken, expectedNonce string) (jwt.MapClaims, error) {
	if strings.TrimSpace(rawToken) == "" || strings.TrimSpace(expectedNonce) == "" {
		return nil, errors.New("invalid OpenAI ID token")
	}
	claims := jwt.MapClaims{}
	parse := func(keys map[string]*rsa.PublicKey) error {
		_, err := jwt.ParseWithClaims(rawToken, claims, func(token *jwt.Token) (any, error) {
			if token.Method != jwt.SigningMethodRS256 {
				return nil, errors.New("invalid signing method")
			}
			kid, ok := token.Header["kid"].(string)
			if !ok || strings.TrimSpace(kid) == "" {
				return nil, errors.New("invalid signing header")
			}
			key := keys[kid]
			if key == nil {
				return nil, errSIWCUnknownSigningKey
			}
			return key, nil
		},
			jwt.WithValidMethods([]string{"RS256"}),
			jwt.WithIssuer(d.Issuer),
			jwt.WithAudience(clientID),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
			jwt.WithJSONNumber(),
			jwt.WithLeeway(5*time.Second),
		)
		return err
	}
	keys, err := s.jwksLocked(ctx, client, d.JWKSURI, false)
	if err != nil {
		return nil, fmt.Errorf("verify OpenAI ID token: %w", err)
	}
	err = parse(keys)
	if errors.Is(err, errSIWCUnknownSigningKey) {
		keys, jerr := s.jwksLocked(ctx, client, d.JWKSURI, true)
		if jerr != nil {
			return nil, fmt.Errorf("verify OpenAI ID token: %w", jerr)
		}
		claims = jwt.MapClaims{}
		err = parse(keys)
	}
	if err != nil {
		return nil, errors.New("invalid OpenAI ID token")
	}
	nonce, _ := claims["nonce"].(string)
	subject, _ := claims["sub"].(string)
	issuedAt, err := claims.GetIssuedAt()
	if err != nil || issuedAt == nil || subtle.ConstantTimeCompare([]byte(nonce), []byte(expectedNonce)) != 1 || strings.TrimSpace(subject) == "" {
		return nil, errors.New("invalid OpenAI identity claims")
	}
	if sid, exists := claims["sid"]; exists {
		if value, ok := sid.(string); !ok || strings.TrimSpace(value) == "" {
			return nil, errors.New("invalid OpenAI session identifier")
		}
	}
	return claims, nil
}

type siwcFlexInt int

func (f *siwcFlexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	*f = siwcFlexInt(n)
	return nil
}

type siwcTokenResponse struct {
	AccessToken  string      `json:"access_token"`
	RefreshToken string      `json:"refresh_token"`
	IDToken      string      `json:"id_token"`
	TokenType    string      `json:"token_type"`
	ExpiresIn    siwcFlexInt `json:"expires_in"`
	Scope        string      `json:"scope"`
}

func siwcOAuthErrorCode(raw []byte) string {
	var doc struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &doc) == nil && strings.TrimSpace(doc.Error) != "" {
		return truncateString(strings.TrimSpace(doc.Error), 120)
	}
	return ""
}

func isUnusableRefreshCode(code string) bool {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "invalid_grant", "invalid_refresh_token", "token_expired", "refresh_token_expired", "refresh_token_invalidated", "refresh_token_reused":
		return true
	default:
		return false
	}
}

func (s *chatGPTAuthStore) refreshLocked(ctx context.Context, client *http.Client, a *siwcAccount, now time.Time) error {
	d, err := s.discoveryLocked(ctx, client, s.issuerFor(a))
	if err != nil {
		return fmt.Errorf("ChatGPT token refresh failed: %w", err)
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {a.ClientID},
		"refresh_token": {a.RefreshToken},
		"resource":      {siwcResource},
	}
	status, raw, err := siwcPostForm(ctx, client, d.TokenEndpoint, form)
	if err != nil {
		return fmt.Errorf("ChatGPT token refresh failed: %w", err)
	}
	if status != http.StatusOK {
		code := siwcOAuthErrorCode(raw)
		if isUnusableRefreshCode(code) {
			a.AccessToken = ""
			a.RefreshToken = ""
			a.IDToken = ""
			a.TokenType = ""
			a.ExpiresIn = 0
			a.Scopes = nil
			a.SavedAt = time.Time{}
			if serr := s.saveAccountLocked(a); serr != nil {
				slog.Warn("[llm] cleared unusable ChatGPT tokens in memory but could not update the credential record", "client_id", a.ClientID, "err", serr)
			}
			return fmt.Errorf("%w: %s", errChatGPTRefreshTokenUnusable, strings.ToLower(strings.TrimSpace(code)))
		}
		if code != "" {
			return fmt.Errorf("ChatGPT token refresh failed: %s", code)
		}
		return fmt.Errorf("ChatGPT token refresh failed (HTTP %d)", status)
	}
	var tok siwcTokenResponse
	if err := json.Unmarshal(raw, &tok); err != nil {
		return errors.New("ChatGPT token refresh returned invalid JSON")
	}
	if strings.TrimSpace(tok.AccessToken) == "" {
		return errors.New("ChatGPT token refresh returned no access token")
	}
	a.AccessToken = tok.AccessToken
	if strings.TrimSpace(tok.RefreshToken) != "" {
		a.RefreshToken = tok.RefreshToken
	}
	if strings.TrimSpace(tok.TokenType) != "" {
		a.TokenType = tok.TokenType
	}
	if tok.ExpiresIn > 0 {
		a.ExpiresIn = int(tok.ExpiresIn)
	} else {
		a.ExpiresIn = 3600
	}
	if scopes := strings.Fields(tok.Scope); len(scopes) > 0 {
		a.Scopes = scopes
	}
	// The retained ID token remains the id_token_hint for later reauthorization.
	a.SavedAt = now.UTC()
	if err := s.saveAccountLocked(a); err != nil {
		return fmt.Errorf("save refreshed ChatGPT credentials: %w", err)
	}
	return nil
}

func siwcPostForm(ctx context.Context, client *http.Client, endpoint string, form url.Values) (int, []byte, error) {
	hc := siwcHTTPClient(client)
	reqCtx, cancel := context.WithTimeout(ctx, siwcRefreshTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, siwcMaxBody))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, raw, nil
}

// ---- login transactions ----

// ValidateSIWCRedirectURI enforces the SIWC loopback callback contract:
// http://127.0.0.1[:port]/auth/callback (never localhost, other hosts, or paths).
func ValidateSIWCRedirectURI(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Path != siwcCallbackPath ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("ChatGPT redirect URI must be http://127.0.0.1[:port]/auth/callback")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("ChatGPT redirect URI has an invalid port")
		}
	}
	return nil
}

type ChatGPTLoginStart struct {
	LoginID          string    `json:"login_id"`
	AuthorizationURL string    `json:"authorization_url"`
	RedirectURI      string    `json:"redirect_uri"`
	ClientID         string    `json:"client_id"`
	ExpiresAt        time.Time `json:"expires_at"`
}

type ChatGPTLoginStatus struct {
	Status string             `json:"status"`
	Error  string             `json:"error,omitempty"`
	Auth   *ChatGPTAuthStatus `json:"auth,omitempty"`
}

type ChatGPTLoginCallbackResult struct {
	OK      bool
	LoginID string
	Email   string
	Message string
	Auth    *ChatGPTAuthStatus
}

type siwcLoginSession struct {
	ID               string
	State            string
	Nonce            string
	CodeVerifier     string
	RedirectURI      string
	Issuer           string
	ExistingClientID string
	ExistingSubject  string
	ExistingIDToken  string
	ExistingEmail    string
	ExpiresAt        time.Time
	Used             bool
	Status           string
	Err              string
	Auth             *ChatGPTAuthStatus
}

var (
	siwcLoginMu       sync.Mutex
	siwcLoginsByID    = map[string]*siwcLoginSession{}
	siwcLoginsByState = map[string]*siwcLoginSession{}
)

func cleanupSIWCLoginsLocked(now time.Time) {
	for id, sess := range siwcLoginsByID {
		if now.After(sess.ExpiresAt) {
			delete(siwcLoginsByID, id)
			if siwcLoginsByState[sess.State] == sess {
				delete(siwcLoginsByState, sess.State)
			}
		}
	}
}

func randomSIWCToken(bytesN int) (string, error) {
	b := make([]byte, bytesN)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// StartChatGPTLogin begins a new registration (existingClientID empty) or
// reauthorization of a saved registration (existingClientID set). issuer is a
// test seam; empty uses the production OpenAI issuer.
func StartChatGPTLogin(ctx context.Context, client *http.Client, redirectURI, existingClientID, issuer string) (*ChatGPTLoginStart, error) {
	redirectURI = strings.TrimSpace(redirectURI)
	if err := ValidateSIWCRedirectURI(redirectURI); err != nil {
		return nil, err
	}
	issuer = normalizeSIWCIdentityIssuer(issuer)
	existingClientID = strings.TrimSpace(existingClientID)
	if existingClientID != "" && !validSIWCClientID(existingClientID) {
		return nil, errors.New("invalid saved ChatGPT client_id")
	}
	hostID, err := readSIWCHostID(true)
	if err != nil {
		return nil, err
	}
	st := chatGPTStoreFor(ChatGPTCredentialDir(), issuer)
	var existing *siwcAccount
	st.mu.Lock()
	d, err := st.discoveryLocked(ctx, client, issuer)
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	if existingClientID != "" {
		existing, err = st.loadAccountLocked(existingClientID)
		if err != nil {
			st.mu.Unlock()
			return nil, err
		}
		if st.issuerFor(existing) != issuer {
			st.mu.Unlock()
			return nil, errors.New("saved ChatGPT registration belongs to a different issuer")
		}
	}
	st.mu.Unlock()

	state, err := randomSIWCToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate ChatGPT OAuth state: %w", err)
	}
	nonce, err := randomSIWCToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate ChatGPT OIDC nonce: %w", err)
	}
	verifier, err := randomSIWCToken(64)
	if err != nil {
		return nil, fmt.Errorf("generate ChatGPT PKCE verifier: %w", err)
	}
	loginID, err := randomSIWCToken(18)
	if err != nil {
		return nil, fmt.Errorf("generate ChatGPT login id: %w", err)
	}

	params := url.Values{}
	clientID := siwcDynamicClient
	if existing != nil {
		clientID = existing.ClientID
		params.Set("client_id", existing.ClientID)
		if strings.TrimSpace(existing.IDToken) != "" {
			params.Set("id_token_hint", existing.IDToken)
		}
		if strings.TrimSpace(existing.Email) != "" {
			params.Set("login_hint", existing.Email)
		}
	} else {
		params.Set("client_id", siwcDynamicClient)
		params.Set("agent_name_hint", siwcAgentName)
	}
	params.Set("ext_agent_host_id", hostID)
	params.Set("response_type", "code")
	params.Set("redirect_uri", redirectURI)
	params.Set("scope", siwcScopes)
	params.Set("resource", siwcResource)
	params.Set("state", state)
	params.Set("nonce", nonce)
	params.Set("code_challenge_method", "S256")
	params.Set("code_challenge", pkceChallenge(verifier))
	authURL, err := appendQuery(d.AuthorizationEndpoint, params)
	if err != nil {
		return nil, fmt.Errorf("build ChatGPT authorization URL: %w", err)
	}
	now := time.Now().UTC()
	sess := &siwcLoginSession{
		ID:               loginID,
		State:            state,
		Nonce:            nonce,
		CodeVerifier:     verifier,
		RedirectURI:      redirectURI,
		Issuer:           issuer,
		ExistingClientID: existingClientID,
		ExpiresAt:        now.Add(siwcLoginTTL),
		Status:           "pending",
	}
	if existing != nil {
		sess.ExistingSubject = existing.Subject
		sess.ExistingIDToken = existing.IDToken
		sess.ExistingEmail = existing.Email
	}
	siwcLoginMu.Lock()
	cleanupSIWCLoginsLocked(now)
	siwcLoginsByID[loginID] = sess
	siwcLoginsByState[state] = sess
	siwcLoginMu.Unlock()
	return &ChatGPTLoginStart{
		LoginID:          loginID,
		AuthorizationURL: authURL,
		RedirectURI:      redirectURI,
		ClientID:         clientID,
		ExpiresAt:        sess.ExpiresAt,
	}, nil
}

func appendQuery(endpoint string, values url.Values) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, vs := range values {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// PollChatGPTLogin returns the current status of a started sign-in attempt.
func PollChatGPTLogin(id string) ChatGPTLoginStatus {
	id = strings.TrimSpace(id)
	now := time.Now().UTC()
	siwcLoginMu.Lock()
	defer siwcLoginMu.Unlock()
	cleanupSIWCLoginsLocked(now)
	sess := siwcLoginsByID[id]
	if sess == nil {
		return ChatGPTLoginStatus{Status: "error", Error: "ChatGPT sign-in session expired; start again"}
	}
	switch sess.Status {
	case "complete":
		return ChatGPTLoginStatus{Status: "complete", Auth: sess.Auth}
	case "error":
		return ChatGPTLoginStatus{Status: "error", Error: sess.Err}
	default:
		return ChatGPTLoginStatus{Status: "pending"}
	}
}

func failSIWCLogin(sess *siwcLoginSession, msg string) ChatGPTLoginCallbackResult {
	msg = truncateString(strings.TrimSpace(msg), 500)
	if msg == "" {
		msg = "ChatGPT sign-in failed"
	}
	siwcLoginMu.Lock()
	if sess != nil {
		sess.Status = "error"
		sess.Err = msg
	}
	siwcLoginMu.Unlock()
	res := ChatGPTLoginCallbackResult{Message: msg}
	if sess != nil {
		res.LoginID = sess.ID
	}
	return res
}

// HandleChatGPTCallback validates the OAuth callback, exchanges the code,
// verifies the ID token against JWKS, checks granted scopes, and persists the
// protected credential record. It updates the matching login transaction for
// UI polling.
func HandleChatGPTCallback(ctx context.Context, client *http.Client, query url.Values) ChatGPTLoginCallbackResult {
	state := strings.TrimSpace(query.Get("state"))
	if state == "" {
		return ChatGPTLoginCallbackResult{Message: "invalid ChatGPT sign-in callback: missing state"}
	}
	now := time.Now().UTC()
	siwcLoginMu.Lock()
	cleanupSIWCLoginsLocked(now)
	sess := siwcLoginsByState[state]
	if sess == nil {
		siwcLoginMu.Unlock()
		return ChatGPTLoginCallbackResult{Message: "invalid or expired ChatGPT sign-in state; start again"}
	}
	if sess.Used {
		siwcLoginMu.Unlock()
		return ChatGPTLoginCallbackResult{LoginID: sess.ID, Message: "ChatGPT sign-in callback was already processed"}
	}
	sess.Used = true
	siwcLoginMu.Unlock()

	if oauthErr := strings.TrimSpace(query.Get("error")); oauthErr != "" {
		if oauthErr == "access_denied" {
			return failSIWCLogin(sess, "ChatGPT authorization was declined; ChatGPT plan use is not enabled")
		}
		return failSIWCLogin(sess, "ChatGPT authorization failed: "+truncateString(oauthErr, 120))
	}
	code := strings.TrimSpace(query.Get("code"))
	if code == "" {
		return failSIWCLogin(sess, "invalid ChatGPT sign-in callback: missing authorization code")
	}
	callbackClientID := strings.TrimSpace(query.Get("client_id"))
	clientID := sess.ExistingClientID
	if sess.ExistingClientID == "" {
		if callbackClientID == "" || callbackClientID == siwcDynamicClient || !validSIWCClientID(callbackClientID) {
			return failSIWCLogin(sess, "ChatGPT registration is incomplete: callback did not return a valid issued client_id")
		}
		clientID = callbackClientID
	} else if callbackClientID != "" && callbackClientID != sess.ExistingClientID {
		return failSIWCLogin(sess, "ChatGPT callback returned a different client_id than the saved registration")
	}
	hostID, err := readSIWCHostID(true)
	if err != nil {
		return failSIWCLogin(sess, err.Error())
	}

	st := chatGPTStoreFor(ChatGPTCredentialDir(), sess.Issuer)
	st.mu.Lock()
	account, err := completeSIWCLoginLocked(ctx, client, st, sess, clientID, hostID, code, now)
	st.mu.Unlock()
	if err != nil {
		return failSIWCLogin(sess, err.Error())
	}
	auth := ChatGPTAuthStatusNow()
	siwcLoginMu.Lock()
	sess.Status = "complete"
	sess.Err = ""
	sess.Auth = &auth
	siwcLoginMu.Unlock()
	return ChatGPTLoginCallbackResult{
		OK:      true,
		LoginID: sess.ID,
		Email:   account.Email,
		Message: "Signed in to ARTEX with ChatGPT.",
		Auth:    &auth,
	}
}

func completeSIWCLoginLocked(ctx context.Context, client *http.Client, st *chatGPTAuthStore, sess *siwcLoginSession, clientID, hostID, code string, now time.Time) (*siwcAccount, error) {
	d, err := st.discoveryLocked(ctx, client, sess.Issuer)
	if err != nil {
		return nil, err
	}
	var existing *siwcAccount
	if sess.ExistingClientID != "" {
		existing, err = st.loadAccountLocked(sess.ExistingClientID)
		if err != nil {
			return nil, err
		}
		if st.issuerFor(existing) != sess.Issuer {
			return nil, errors.New("saved ChatGPT registration belongs to a different issuer")
		}
		if existing.Subject != "" && sess.ExistingSubject != "" && existing.Subject != sess.ExistingSubject {
			return nil, errors.New("saved ChatGPT registration identity changed during sign-in")
		}
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"code_verifier": {sess.CodeVerifier},
		"redirect_uri":  {sess.RedirectURI},
		"resource":      {siwcResource},
	}
	status, raw, err := siwcPostForm(ctx, client, d.TokenEndpoint, form)
	if err != nil {
		return nil, fmt.Errorf("ChatGPT authorization code exchange failed: %w", err)
	}
	if status != http.StatusOK {
		codeErr := siwcOAuthErrorCode(raw)
		if codeErr == "" {
			return nil, fmt.Errorf("ChatGPT authorization code exchange failed (HTTP %d)", status)
		}
		if strings.EqualFold(codeErr, "invalid_grant") {
			// The code was consumed/rejected, but a newly registered client ID is
			// retained so the next attempt can start fresh with that issued client
			// ID (SIWC sign-in contract). Keep it as a signed-out registration.
			if sess.ExistingClientID == "" {
				placeholder := &siwcAccount{
					Issuer:         sess.Issuer,
					ClientID:       clientID,
					ExtAgentHostID: hostID,
				}
				if serr := st.saveAccountLocked(placeholder); serr != nil {
					slog.Warn("[llm] could not retain issued ChatGPT client_id after invalid_grant", "client_id", clientID, "err", serr)
				}
			}
			return nil, fmt.Errorf("%w: ChatGPT authorization code was rejected; start sign-in again with the issued client ID", errSIWCInvalidGrant)
		}
		return nil, fmt.Errorf("ChatGPT authorization code exchange failed: %s", codeErr)
	}
	var tok siwcTokenResponse
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, errors.New("ChatGPT token endpoint returned invalid JSON")
	}
	if strings.TrimSpace(tok.AccessToken) == "" || strings.TrimSpace(tok.RefreshToken) == "" || strings.TrimSpace(tok.IDToken) == "" {
		return nil, errors.New("ChatGPT token endpoint returned incomplete credentials")
	}
	claims, err := st.verifyIDTokenLocked(ctx, client, d, clientID, tok.IDToken, sess.Nonce)
	if err != nil {
		return nil, err
	}
	subject, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	if strings.TrimSpace(subject) == "" {
		return nil, errors.New("invalid OpenAI identity claims")
	}
	if existing != nil {
		if existing.Subject != "" && existing.Subject != subject {
			return nil, errors.New("OpenAI ID token identity does not match the selected ChatGPT account")
		}
		if email == "" {
			email = existing.Email
		}
	}
	scopes := strings.Fields(tok.Scope)
	expiresIn := int(tok.ExpiresIn)
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	tokenType := strings.TrimSpace(tok.TokenType)
	if tokenType == "" {
		tokenType = "Bearer"
	}
	account := &siwcAccount{
		Email:          strings.TrimSpace(email),
		Issuer:         sess.Issuer,
		Subject:        subject,
		ClientID:       clientID,
		ExtAgentHostID: hostID,
		IDToken:        tok.IDToken,
		AccessToken:    tok.AccessToken,
		RefreshToken:   tok.RefreshToken,
		TokenType:      tokenType,
		ExpiresIn:      expiresIn,
		Scopes:         scopes,
		SavedAt:        now.UTC(),
	}
	if err := st.saveAccountLocked(account); err != nil {
		return nil, fmt.Errorf("save ChatGPT credential record: %w", err)
	}
	if err := st.writeActiveLocked(clientID); err != nil {
		return nil, fmt.Errorf("set active ChatGPT account: %w", err)
	}
	return account, nil
}
