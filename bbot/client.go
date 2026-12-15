// Package bbot is a thin client for the optional bbot recon sidecar.
//
// The sidecar runs bbot outside the sandbox worker (it needs DNS and the
// third-party recon sources the per-task egress proxy denies) and exposes a
// small passive-scan API. The panel keeps authorization: agent tools check the
// task's operator-approved scope before they start a scan, and write the
// returned output.json into the run directory for ingest_bbot.
//
// The service is optional. Set ARTEX_BBOT_URL (for example
// http://bbot:8090) to enable it; ARTEX_BBOT_API_KEY adds a bearer token for
// deployments that put the sidecar behind an authenticating proxy.
package bbot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// MaxOutputBytes bounds one output.json fetch. Passive scans are small; a
// larger file means a misconfigured scan, not a result the model could ingest.
const MaxOutputBytes int64 = 64 << 20

// ErrNotConfigured is returned when ARTEX_BBOT_URL is empty.
var ErrNotConfigured = errors.New("bbot sidecar is not configured: set ARTEX_BBOT_URL")

// Health is the sidecar's health document.
type Health struct {
	OK          bool   `json:"ok"`
	Version     string `json:"version"`
	BbotVersion string `json:"bbot_version"`
	Busy        bool   `json:"busy"`
}

// ScanRequest starts one passive scan. The sidecar fixes the module set and
// runs seeds-only (Mode P, zero target contact); the panel tool validates the
// seeds against the task's approved scope before it sends this.
type ScanRequest struct {
	ScanName       string   `json:"scan_name,omitempty"`
	Seeds          []string `json:"seeds"`
	Preset         string   `json:"preset,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// Scan is one job's state.
type Scan struct {
	ID         string   `json:"id"`
	ScanName   string   `json:"scan_name"`
	Status     string   `json:"status"` // running | done | failed | cancelled
	Seeds      []string `json:"seeds"`
	StartedAt  string   `json:"started_at,omitempty"`
	FinishedAt string   `json:"finished_at,omitempty"`
	ExitCode   int      `json:"exit_code"`
	Error      string   `json:"error,omitempty"`
	Bytes      int64    `json:"bytes,omitempty"`
	LogTail    string   `json:"log_tail,omitempty"`
}

// Terminal reports whether the scan has reached a final state.
func (s Scan) Terminal() bool {
	switch strings.ToLower(strings.TrimSpace(s.Status)) {
	case "done", "failed", "cancelled":
		return true
	}
	return false
}

// Client talks to one bbot sidecar.
type Client struct {
	baseURL    string
	baseParsed *url.URL
	baseErr    error
	apiKey     string
	http       *http.Client
}

// FromEnv builds a client from ARTEX_BBOT_URL and ARTEX_BBOT_API_KEY.
func FromEnv() *Client {
	return New(os.Getenv("ARTEX_BBOT_URL"), os.Getenv("ARTEX_BBOT_API_KEY"))
}

func bbotTransport() *http.Transport {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		clone := t.Clone()
		clone.Proxy = nil
		return clone
	}
	return &http.Transport{Proxy: nil}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

// New builds a client for baseURL. An empty baseURL yields a disabled client
// whose every call returns ErrNotConfigured.
func New(baseURL, apiKey string) *Client {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	c := &Client{baseURL: trimmed, apiKey: strings.TrimSpace(apiKey)}
	if trimmed != "" {
		u, err := url.Parse(trimmed)
		switch {
		case err != nil:
			c.baseErr = fmt.Errorf("invalid bbot URL: %w", err)
		case u.Scheme != "http" && u.Scheme != "https":
			c.baseErr = fmt.Errorf("bbot URL scheme %q is not allowed (only http and https)", u.Scheme)
		case u.Host == "":
			c.baseErr = errors.New("bbot URL must include a host")
		case u.User != nil:
			c.baseErr = errors.New("bbot URL must not contain embedded credentials; use ARTEX_BBOT_API_KEY")
		default:
			c.baseParsed = u
		}
	}
	// Proxy is disabled and cross-host redirects are refused so the request and
	// its bearer token never leave the configured sidecar origin.
	c.http = &http.Client{
		Transport: bbotTransport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("bbot: stopped after 5 redirects")
			}
			if !sameOrigin(c.baseParsed, req.URL) {
				return fmt.Errorf("bbot: refusing redirect to different host %s", req.URL.Host)
			}
			return nil
		},
	}
	return c
}

// Configured reports whether a base URL is set.
func (c *Client) Configured() bool { return c != nil && c.baseURL != "" }

// BaseURL is the configured endpoint, for diagnostics.
func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.baseURL
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, contentType string) (json.RawMessage, error) {
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("build bbot request: %w", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bbot request failed: %w", err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("read bbot response: %w", err)
	}
	if len(payload) > 1<<20 {
		return nil, errors.New("bbot response exceeds 1 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("bbot returned HTTP %d: %s", resp.StatusCode, trimMessage(payload))
	}
	return json.RawMessage(payload), nil
}

func trimMessage(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 400 {
		s = s[:400] + "..."
	}
	return s
}

// Health calls GET /v1/health.
func (c *Client) Health(ctx context.Context) (Health, error) {
	raw, err := c.do(ctx, http.MethodGet, "/v1/health", nil, "")
	if err != nil {
		return Health{}, err
	}
	var h Health
	if err := json.Unmarshal(raw, &h); err != nil {
		return Health{}, fmt.Errorf("decode bbot health: %w", err)
	}
	return h, nil
}

// Start calls POST /v1/scans and returns the accepted job.
func (c *Client) Start(ctx context.Context, req ScanRequest) (Scan, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return Scan{}, err
	}
	raw, err := c.do(ctx, http.MethodPost, "/v1/scans", strings.NewReader(string(body)), "application/json")
	if err != nil {
		return Scan{}, err
	}
	var s Scan
	if err := json.Unmarshal(raw, &s); err != nil {
		return Scan{}, fmt.Errorf("decode bbot scan: %w", err)
	}
	return s, nil
}

// Scan calls GET /v1/scans/{id}.
func (c *Client) Scan(ctx context.Context, id string) (Scan, error) {
	if err := ValidID(id); err != nil {
		return Scan{}, err
	}
	raw, err := c.do(ctx, http.MethodGet, "/v1/scans/"+url.PathEscape(id), nil, "")
	if err != nil {
		return Scan{}, err
	}
	var s Scan
	if err := json.Unmarshal(raw, &s); err != nil {
		return Scan{}, fmt.Errorf("decode bbot scan: %w", err)
	}
	return s, nil
}

// Scans calls GET /v1/scans.
func (c *Client) Scans(ctx context.Context, limit int) ([]Scan, error) {
	q := ""
	if limit > 0 {
		q = "?limit=" + strconv.Itoa(limit)
	}
	raw, err := c.do(ctx, http.MethodGet, "/v1/scans"+q, nil, "")
	if err != nil {
		return nil, err
	}
	var out struct {
		Scans []Scan `json:"scans"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode bbot scans: %w", err)
	}
	if out.Scans == nil {
		out.Scans = []Scan{}
	}
	return out.Scans, nil
}

// Output calls GET /v1/scans/{id}/output and returns output.json.
func (c *Client) Output(ctx context.Context, id string) ([]byte, error) {
	if err := ValidID(id); err != nil {
		return nil, err
	}
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/scans/"+url.PathEscape(id)+"/output", nil)
	if err != nil {
		return nil, err
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bbot request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		payload, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("bbot returned HTTP %d: %s", resp.StatusCode, trimMessage(payload))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxOutputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read bbot output: %w", err)
	}
	if int64(len(data)) > MaxOutputBytes {
		return nil, fmt.Errorf("bbot output exceeds %d bytes; split the scan", MaxOutputBytes)
	}
	return data, nil
}

// ValidID accepts the identifiers the sidecar issues.
func ValidID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("scan id is required")
	}
	if len(id) > 64 {
		return errors.New("scan id is too long")
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return errors.New("scan id contains invalid characters")
		}
	}
	return nil
}

// DefaultStatusTimeout bounds one status read when the caller has no deadline.
const DefaultStatusTimeout = 15 * time.Second
