package qai

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Client performs authenticated HTTP requests against a Quantum AI endpoint.
// It is vendor-agnostic: adapters choose paths and payloads, the client only
// handles credentials, proxies, timeouts and response normalization.
type Client struct {
	cfg         ProviderConfig
	http        *http.Client
	token       string
	tokenExpiry time.Time
	tokenMu     sync.Mutex
}

// NewClient builds a client for one provider configuration.
func NewClient(cfg ProviderConfig) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	to := cfg.Timeout
	if to <= 0 {
		to = 120 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if proxy := strings.TrimSpace(cfg.Proxy); proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid proxy URL %q", proxy)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &Client{cfg: cfg, http: &http.Client{Transport: tr, Timeout: to}}, nil
}

// Do sends a JSON request and returns the decoded response body. Non-2xx
// responses are returned as errors carrying "status <code>:" so the existing
// llmpool/health machinery can classify them the same way it classifies LLM
// provider errors.
func (c *Client) Do(ctx context.Context, method, path string, payload any, out any) (int, error) {
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return 0, fmt.Errorf("encode request: %w", err)
		}
	}
	full := c.cfg.BaseURL
	if path != "" {
		full = strings.TrimRight(full, "/") + "/" + strings.TrimLeft(path, "/")
	}
	req, err := http.NewRequestWithContext(ctx, method, full, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if err := c.authorize(ctx, req, body); err != nil {
		return 0, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("transport: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 512 {
			msg = msg[:512] + "…"
		}
		return resp.StatusCode, fmt.Errorf("status %d: %s", resp.StatusCode, msg)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

func (c *Client) authorize(ctx context.Context, req *http.Request, body []byte) error {
	v, _ := VendorByID(c.cfg.Vendor)
	scheme := v.Auth
	if custom := c.cfg.Option("auth"); custom != "" {
		scheme = AuthScheme(custom)
	}
	switch scheme {
	case AuthNone:
		return nil
	case AuthAWS:
		return signAWS(req, body, c.cfg.Option("access_key_id"), c.cfg.Option("secret_access_key"), c.cfg.Option("session_token"), firstNonEmpty(c.cfg.Region, c.cfg.Option("region"), "us-east-1"))
	case AuthOAuth2:
		tok, err := c.oauthToken(ctx)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	case AuthAzureToken, AuthBearer:
		req.Header.Set("Authorization", "Bearer "+c.cfg.Credential())
		if c.cfg.Vendor == "ibm-quantum" {
			req.Header.Set("IBM-API-Version", firstNonEmpty(c.cfg.Option("api_version"), "2024-09-01"))
			if crn := c.cfg.Option("service_crn"); crn != "" {
				req.Header.Set("Service-CRN", crn)
			}
		} else if c.cfg.Vendor == "dwave" {
			req.Header.Set("X-Auth-Token", c.cfg.Credential())
		}
	case AuthAPIKey:
		keyHeader := firstNonEmpty(c.cfg.Option("api_key_header"), "X-API-Key")
		req.Header.Set(keyHeader, c.cfg.Credential())
	default:
		return fmt.Errorf("unsupported auth scheme %q", scheme)
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// oauthToken exchanges client credentials for an access token when an OAuth2
// token URL is configured. Without one, the configured credential is treated
// as an already-minted token (operators often paste one from the console).
func (c *Client) oauthToken(ctx context.Context) (string, error) {
	tokenURL := c.cfg.Option("oauth_token_url")
	if tokenURL == "" {
		return c.cfg.Credential(), nil
	}
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	if c.token != "" && time.Now().Before(c.tokenExpiry) {
		return c.token, nil
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	if id := c.cfg.Option("client_id"); id != "" {
		form.Set("client_id", id)
	}
	form.Set("client_secret", c.cfg.Credential())
	for _, scope := range strings.Fields(c.cfg.Option("oauth_scope")) {
		form.Add("scope", scope)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("oauth token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("oauth token: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("oauth token: status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.AccessToken == "" {
		return "", fmt.Errorf("oauth token: missing access_token")
	}
	c.token = out.AccessToken
	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if ttl > 30*time.Second {
		ttl -= 30 * time.Second
	}
	c.tokenExpiry = time.Now().Add(ttl)
	return c.token, nil
}

// signAWS implements a minimal AWS Signature Version 4 signer for the
// JSON POST requests used by Braket-compatible endpoints. It avoids pulling a
// second AWS SDK into the binary while keeping the signature wire-compatible.
func signAWS(req *http.Request, body []byte, accessKey, secretKey, sessionToken, region string) error {
	if accessKey == "" || secretKey == "" {
		return fmt.Errorf("aws credentials are missing")
	}
	service := firstNonEmpty(strings.Split(req.URL.Host, ".")[0], "braket")
	now := time.Now().UTC()
	date := now.Format("20060102")
	stamp := now.Format("20060102T150405Z")
	payloadHash := sha256Hex(body)

	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}
	host := req.URL.Host
	if req.URL.Port() == "" {
		if req.URL.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	req.Header.Set("Host", host)

	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if sessionToken != "" {
		signed = append(signed, "x-amz-security-token")
	}
	sort.Strings(signed)
	var canonicalHeaders strings.Builder
	for _, k := range signed {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.TrimSpace(req.Header.Get(k)))
		canonicalHeaders.WriteByte('\n')
	}
	canonicalRequest := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.Query().Encode(),
		canonicalHeaders.String(),
		strings.Join(signed, ";"),
		payloadHash,
	}, "\n")
	scope := strings.Join([]string{date, region, service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		stamp,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")
	kDate := hmacSHA256([]byte("AWS4"+secretKey), date)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, strings.Join(signed, ";"), sig))
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = io.WriteString(h, data)
	return h.Sum(nil)
}

// Probe performs a lightweight reachability check of the configured endpoint.
// Auth failures (401/403) still count as "reachable": they tell the operator
// the endpoint exists but the credential needs attention.
func (c *Client) Probe(ctx context.Context) error {
	if IsLocalSimulator(c.cfg) {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.cfg.BaseURL, "/")+"/", nil)
	if err != nil {
		return err
	}
	if err := c.authorize(ctx, req, nil); err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 500 {
		return fmt.Errorf("status %d: endpoint unavailable", resp.StatusCode)
	}
	return nil
}

// ParseStatus extracts a numeric status from a client error, matching the
// convention used by llmpool.shouldFailover.
func ParseStatus(err error) int {
	if err == nil {
		return 0
	}
	s := err.Error()
	i := strings.Index(s, "status ")
	if i < 0 {
		return 0
	}
	s = s[i+len("status "):]
	j := 0
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	n, _ := strconv.Atoi(s[:j])
	return n
}
