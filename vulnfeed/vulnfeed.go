// Package vulnfeed pulls vulnerability records from public feeds at runtime and
// matches them against what ARTEX has already fingerprinted on a target.
//
// It is the fetch-at-runtime layer that knowledge/README.md says a committed
// taxonomy pack cannot be: CISA KEV, the CVE Project's cvelistV5, NVD and OSV
// all change daily, so nothing here is embedded in the image. The watcher in
// server/vulnfeed_watch.go drives it on a ticker.
//
// Nothing in this package turns a record into a finding. A feed says a CVE is
// public and which products it names; whether the version ARTEX observed is
// actually affected stays a hypothesis for a worker or an operator to confirm
// (agent/worker.go version-match rule, docs/external-surface-methodology.md).
package vulnfeed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Source names the feed that produced a record. The values match the
// cve_advisories.source CHECK constraint in db/migrations/0051_cve_advisories.sql.
type Source string

const (
	SourceKEV     Source = "kev"     // CISA Known Exploited Vulnerabilities catalogue
	SourceCVEList Source = "cvelist" // CVE Project cvelistV5 records
	SourceNVD     Source = "nvd"     // NVD REST API 2.0
	SourceOSV     Source = "osv"     // OSV (package ecosystems)
)

// Feed URLs. The KEV and cvelistV5 hosts are the same raw.githubusercontent.com
// the built-in cve_lookup tool already uses, and services.nvd.nist.gov and
// api.osv.dev are both on the egress allowlist
// (egress-guard/lists/base-domains.txt).
//
// They are the defaults; a Client can override any of them, which is how the
// tests point the parsers at an httptest server.
const (
	defaultKEVCatalogURL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
	defaultCVEListAPI    = "https://api.github.com/repos/CVEProject/cvelistV5"
	defaultCVEListRaw    = "https://raw.githubusercontent.com/CVEProject/cvelistV5"
	defaultNVDSearchURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	defaultOSVBaseURL    = "https://api.osv.dev/v1"
)

// KEVCatalogURL and OSVQueryURL are the public locations, kept for callers that
// only need to build a link rather than fetch.
const KEVCatalogURL = defaultKEVCatalogURL

const (
	defaultTimeout   = 30 * time.Second
	defaultMaxBytes  = 16 << 20 // the KEV catalogue is ~2 MB; CVE records are small
	defaultUserAgent = "artex-vulnfeed/1.0"
	// SummaryMaxBounds the stored summary so one verbose feed cannot put an
	// unbounded string in a column that is rendered in the panel.
	SummaryMaxBytes = 2000
)

// Advisory is one public vulnerability record as a feed reported it.
//
// The time fields are zero when the feed supplied none. CVSS is paired with
// HasCVSS because a feed that reported no score is different from a real 0.0.
type Advisory struct {
	CVEID  string
	Source Source

	Published time.Time
	Modified  time.Time

	Vendor  string
	Product string
	Summary string
	CWEs    []string
	CPEs    []string

	InKEV             bool
	KEVDateAdded      string // YYYY-MM-DD, as the catalogue states it
	KEVRequiredAction string
	KEVRansomware     bool

	CVSS    float64
	HasCVSS bool

	Raw json.RawMessage
}

// Client fetches from the feeds. A nil *Client is not usable; build one with
// NewClient. Tests inject an HTTPClient backed by an httptest server.
type Client struct {
	HTTPClient *http.Client
	MaxBytes   int64
	UserAgent  string
	Now        func() time.Time

	// Feed locations. Empty means the production default from the const block
	// above; tests set these to an httptest server so the parsers run against
	// fixtures instead of the live feeds.
	KEVCatalogURL string
	CVEListAPI    string
	CVEListRaw    string
	NVDSearchURL  string
	OSVBaseURL    string
}

// NewClient returns a Client with production defaults: a 30 second timeout, a
// response cap, and a User-Agent, because the GitHub API rejects a request
// without one.
func NewClient() *Client {
	return &Client{
		HTTPClient: &http.Client{
			Timeout: defaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		MaxBytes:  defaultMaxBytes,
		UserAgent: defaultUserAgent,
		Now:       time.Now,
	}
}

func (c *Client) httpClient() *http.Client {
	if c == nil || c.HTTPClient == nil {
		return http.DefaultClient
	}
	return c.HTTPClient
}

func (c *Client) maxBytes() int64 {
	if c == nil || c.MaxBytes <= 0 {
		return defaultMaxBytes
	}
	return c.MaxBytes
}

func (c *Client) userAgent() string {
	if c == nil || strings.TrimSpace(c.UserAgent) == "" {
		return defaultUserAgent
	}
	return c.UserAgent
}

// The resolvers fall back to the production default when a field is unset, so a
// zero Client still talks to the real feeds.

func (c *Client) kevCatalogURL() string {
	if c == nil || strings.TrimSpace(c.KEVCatalogURL) == "" {
		return defaultKEVCatalogURL
	}
	return c.KEVCatalogURL
}

func (c *Client) cveListAPIURL() string {
	if c == nil || strings.TrimSpace(c.CVEListAPI) == "" {
		return defaultCVEListAPI
	}
	return strings.TrimRight(c.CVEListAPI, "/")
}

func (c *Client) cveListRawURL() string {
	if c == nil || strings.TrimSpace(c.CVEListRaw) == "" {
		return defaultCVEListRaw
	}
	return strings.TrimRight(c.CVEListRaw, "/")
}

func (c *Client) nvdSearchURL() string {
	if c == nil || strings.TrimSpace(c.NVDSearchURL) == "" {
		return defaultNVDSearchURL
	}
	return c.NVDSearchURL
}

func (c *Client) osvBaseURL() string {
	if c == nil || strings.TrimSpace(c.OSVBaseURL) == "" {
		return defaultOSVBaseURL
	}
	return strings.TrimRight(c.OSVBaseURL, "/")
}

// getJSON performs a capped GET and decodes the body into out.
func (c *Client) getJSON(ctx context.Context, rawURL string, out any) error {
	return c.doJSON(ctx, rawURL, http.MethodGet, nil, out)
}

// postJSON performs a capped POST with a JSON body and decodes the reply.
func (c *Client) postJSON(ctx context.Context, rawURL string, body, out any) error {
	return c.doJSON(ctx, rawURL, http.MethodPost, body, out)
}

func (c *Client) doJSON(ctx context.Context, rawURL, method string, body, out any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("vulnfeed: encode request: %w", err)
		}
		reader = strings.NewReader(string(encoded))
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return fmt.Errorf("vulnfeed: build request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent())
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("vulnfeed: %s %s: %w", method, rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vulnfeed: %s %s: HTTP %d", method, rawURL, resp.StatusCode)
	}

	limit := c.maxBytes()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("vulnfeed: read %s: %w", rawURL, err)
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("vulnfeed: %s exceeded the %d byte response cap", rawURL, limit)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("vulnfeed: decode %s: %w", rawURL, err)
	}
	return nil
}

// parseTimestamp reads the RFC 3339 timestamps the feeds use, accepting a date
// only. It returns the zero time when the value is absent or unparseable,
// because a missing timestamp is feed noise, not a fetch failure.
func parseTimestamp(value string) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, value); err == nil {
			return t
		}
	}
	return time.Time{}
}

// mustRaw keeps the feed's own record alongside the parsed fields, so a
// reviewer can check what the feed actually said without re-fetching it. A
// record that will not marshal is stored as nil rather than failing the fetch:
// the parsed fields are the useful part.
func mustRaw(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return data
}

// capSummary trims a feed-supplied description to SummaryMaxBytes on a rune
// boundary, so a multi-byte tail is never cut mid-character.
func capSummary(s string) string {
	if len(s) <= SummaryMaxBytes {
		return s
	}
	cut := SummaryMaxBytes
	for cut > 0 && !utf8Boundary(s, cut) {
		cut--
	}
	return strings.TrimRight(s[:cut], " \t\r\n")
}

// utf8Boundary reports whether b falls on a rune start.
func utf8Boundary(s string, b int) bool {
	for b > 0 && b < len(s) {
		if s[b]&0xC0 != 0x80 {
			return true
		}
		b--
	}
	return b == 0
}

// encodeURLValues builds a query string, skipping empty values so an unused
// filter never narrows a feed query to nothing.
func encodeURLValues(pairs ...string) string {
	values := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if v := strings.TrimSpace(pairs[i+1]); v != "" {
			values.Set(pairs[i], v)
		}
	}
	return values.Encode()
}
