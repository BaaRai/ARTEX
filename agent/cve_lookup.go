package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	cveLookupMaxResponseBytes   = 1 << 20
	cveLookupMaxToolRecordBytes = 16 << 10
	cveLookupMaxRenderedBytes   = 24 << 10
	cveLookupCacheTTL           = 15 * time.Minute
	cveLookupCacheEntries       = 256
	cveLookupTimeout            = 5 * time.Second
	nvdCVERequestInterval       = 6 * time.Second
	cveLookupBaseURL            = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
	cveLookupNVDBaseURL         = "https://services.nvd.nist.gov/rest/json/cves/2.0"
)

var cveLookupIDPattern = regexp.MustCompile(`(?i)^CVE-([0-9]{4})-(0[0-9]{3}|[1-9][0-9]{3,18})$`)
var processCVELookup = newCVELookupClient(nil, cveLookupBaseURL, cveLookupMaxResponseBytes, cveLookupCacheTTL)

type cveLookupEntry struct {
	body      string
	expiresAt time.Time
}

// cveLookupClient fetches one public CVE record by its identifier. It never
// accepts an asset, host, URL, or other target-controlled value.
type cveLookupClient struct {
	httpClient  *http.Client
	baseURL     string
	maxBytes    int64
	ttl         time.Duration
	now         func() time.Time
	policyAware bool
	nvdDelay    time.Duration
	nvdNext     time.Time

	mu    sync.Mutex
	cache map[string]cveLookupEntry
}

func newCVELookupClient(client *http.Client, baseURL string, maxBytes int64, ttl time.Duration) *cveLookupClient {
	policyAware := client == nil
	if client == nil {
		client = &http.Client{
			Timeout: cveLookupTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if maxBytes <= 0 {
		maxBytes = cveLookupMaxResponseBytes
	}
	if ttl <= 0 {
		ttl = cveLookupCacheTTL
	}
	return &cveLookupClient{
		httpClient:  client,
		baseURL:     strings.TrimRight(baseURL, "/"),
		maxBytes:    maxBytes,
		ttl:         ttl,
		now:         time.Now,
		policyAware: policyAware,
		nvdDelay:    nvdCVERequestInterval,
		cache:       make(map[string]cveLookupEntry),
	}
}

func (c *cveLookupClient) requestClient(ctx context.Context, proxy, caCert string) (*http.Client, func(), error) {
	if !c.policyAware {
		return c.httpClient, func() {}, nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// ARTEX's selected route is explicit in proxy. An empty setting means direct
	// egress, so ambient HTTP(S)_PROXY variables cannot silently change routing.
	transport.Proxy = nil
	if proxy != "" {
		proxyURL, err := url.Parse(proxy)
		if err != nil || proxyURL.Scheme == "" || proxyURL.Host == "" {
			transport.CloseIdleConnections()
			return nil, func() {}, errors.New("configured CVE lookup proxy is invalid")
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	if caCert != "" {
		pem, err := os.ReadFile(caCert)
		if err != nil {
			transport.CloseIdleConnections()
			return nil, func() {}, errors.New("configured CVE lookup proxy certificate is unavailable")
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			transport.CloseIdleConnections()
			return nil, func() {}, errors.New("configured CVE lookup proxy certificate is invalid")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	_, scoped := intercept.TargetScopeFromContext(ctx)
	dial := intercept.PinnedDialer("cve_lookup", scoped)
	if SandboxRequired() {
		policyFn := func(callCtx context.Context) *sandbox.EgressPolicy {
			if _, ok := SandboxRunInfoFromContext(callCtx); ok {
				return SandboxEgressPolicy(callCtx)
			}
			return SandboxEgressPolicy(ctx)
		}
		if proxyFor := transport.Proxy; proxyFor != nil {
			transport.Proxy = func(request *http.Request) (*url.URL, error) {
				policy := policyFn(request.Context())
				if policy == nil {
					return nil, errors.New("sandbox cve_lookup blocked: missing task egress policy")
				}
				if _, err := policy.ResolveAndCheck(request.Context(), request.URL.Hostname()); err != nil {
					return nil, fmt.Errorf("sandbox cve_lookup blocked: %w", err)
				}
				return proxyFor(request)
			}
		}
		dial = sandboxScopeDialContextDynamic("cve_lookup", policyFn, SandboxProxyHop(proxy), dial)
	}
	transport.DialContext = dial
	client := *c.httpClient
	client.Transport = transport
	return &client, transport.CloseIdleConnections, nil
}

func defaultCVELookupClient() *cveLookupClient {
	return processCVELookup
}

func normalizeCVELookupID(raw string) (id, path string, err error) {
	m := cveLookupIDPattern.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return "", "", errors.New("CVE ID must look like CVE-2025-1234")
	}
	year, _ := strconv.Atoi(m[1])
	number, parseErr := strconv.ParseUint(m[2], 10, 64)
	if parseErr != nil || year < 1999 || number == 0 {
		return "", "", errors.New("CVE ID is outside the supported range")
	}
	id = "CVE-" + m[1] + "-" + m[2]
	// Vulnrichment stores records in year/NNxxx/ID.json buckets, where NN is
	// the CVE sequence number divided by 1000 (for example 23296 -> 23xxx).
	bucket := strconv.FormatUint(number/1000, 10) + "xxx"
	return id, m[1] + "/" + bucket + "/" + id + ".json", nil
}

func (c *cveLookupClient) lookup(ctx context.Context, rawID string) (string, error) {
	return c.lookupVia(ctx, rawID, "", "")
}

func (c *cveLookupClient) lookupVia(ctx context.Context, rawID, proxy, caCert string) (string, error) {
	id, path, err := normalizeCVELookupID(rawID)
	if err != nil {
		return "", err
	}
	if c == nil || c.httpClient == nil || c.baseURL == "" {
		return "", errors.New("CVE lookup is unavailable while ARTEX is offline")
	}

	requestURL := c.baseURL + "/" + path
	if result := intercept.GateRenderedURL(ctx, "cve_lookup", requestURL); result.Code != "" {
		message := "CVE lookup blocked by task target policy (" + result.Code + ")"
		if result.Reason != "" {
			message += ": " + result.Reason
		}
		return "", errors.New(message)
	}
	if SandboxRequired() {
		policyCtx, cancel := context.WithTimeout(ctx, cveLookupTimeout)
		defer cancel()
		policy := SandboxEgressPolicy(policyCtx)
		if policy == nil {
			return "", errors.New("CVE lookup blocked by task sandbox egress policy: missing task policy")
		}
		if err := policy.CheckURL(policyCtx, requestURL); err != nil {
			if errors.Is(err, sandbox.ErrEgressDNS) {
				return "", errors.New("CVE lookup could not resolve the CISA Vulnrichment host")
			}
			return "", fmt.Errorf("CVE lookup blocked by task sandbox egress policy: %w", err)
		}
	}
	requestCtx, cancel := context.WithTimeout(ctx, cveLookupTimeout)
	defer cancel()
	now := c.now()
	c.mu.Lock()
	if cached, ok := c.cache[id]; ok {
		if now.Before(cached.expiresAt) {
			c.mu.Unlock()
			return cached.body, nil
		}
		delete(c.cache, id)
	}
	c.mu.Unlock()

	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, requestURL, nil)
	if err != nil {
		return "", errors.New("CVE lookup request could not be prepared")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "ARTEX-cve-lookup")
	if proxy != "" && caCert != "" && !SandboxRequired() {
		proxy = RecordingProxyTaskURLFor(proxy, recordingProxyTaskID(ctx, nil), false)
	}
	requestClient, closeTransport, err := c.requestClient(requestCtx, proxy, caCert)
	if err != nil {
		return "", err
	}
	defer closeTransport()
	type fetchedRecord struct {
		status int
		body   []byte
	}
	fetched, err := egress.Do(egress.Current(), requestCtx, request.URL, func() (*fetchedRecord, error) {
		response, err := requestClient.Do(request)
		if err != nil {
			if errors.Is(err, sandbox.ErrEgressDNS) {
				return nil, errors.New("CVE lookup could not resolve the CISA Vulnrichment host")
			}
			if code, blocked := intercept.IsTargetBlocked(err); blocked {
				return nil, fmt.Errorf("CVE lookup blocked by task target policy (%s): %s", code, err.Error())
			}
			// An egress proxy can reject CONNECT after the Proxy hook ran. Its
			// response body is hidden by net/http, so re-check current task policy
			// only for a CONNECT 403 and classify it only when that policy now denies
			// the fixed origin. Other proxy failures remain ordinary upstream errors.
			if SandboxRequired() && strings.Contains(err.Error(), "proxyconnect tcp: Forbidden") {
				if policy := SandboxEgressPolicy(request.Context()); policy != nil {
					if policyErr := policy.CheckURL(request.Context(), requestURL); policyErr != nil {
						if errors.Is(policyErr, sandbox.ErrEgressDNS) {
							return nil, errors.New("CVE lookup could not resolve the CISA Vulnrichment host")
						}
						return nil, fmt.Errorf("CVE lookup blocked by task sandbox egress policy: %w", policyErr)
					}
				}
			}
			if strings.Contains(err.Error(), "sandbox cve_lookup blocked") {
				return nil, fmt.Errorf("CVE lookup blocked by task sandbox egress policy: %s", err.Error())
			}
			return nil, errors.New("CVE lookup is unavailable (offline or upstream error)")
		}
		defer response.Body.Close()
		limited := io.LimitReader(response.Body, c.maxBytes+1)
		body, err := io.ReadAll(limited)
		if err != nil {
			return nil, errors.New("CVE lookup response could not be read")
		}
		if int64(len(body)) > c.maxBytes {
			return nil, fmt.Errorf("CVE lookup response exceeded the %d byte limit", c.maxBytes)
		}
		return &fetchedRecord{status: response.StatusCode, body: body}, nil
	})
	if err != nil {
		return "", err
	}
	if fetched.status == http.StatusNotFound {
		return "", fmt.Errorf("%s was not found in CISA Vulnrichment", id)
	}
	if fetched.status != http.StatusOK {
		return "", fmt.Errorf("CVE lookup is unavailable: CISA Vulnrichment returned HTTP %d", fetched.status)
	}
	body := fetched.body
	var record struct {
		Metadata struct {
			ID string `json:"cveId"`
		} `json:"cveMetadata"`
	}
	if err := json.Unmarshal(body, &record); err != nil || !strings.EqualFold(record.Metadata.ID, id) {
		return "", errors.New("CVE lookup returned an invalid or mismatched record")
	}

	c.mu.Lock()
	if len(c.cache) >= cveLookupCacheEntries {
		for key, cached := range c.cache {
			if !now.Before(cached.expiresAt) {
				delete(c.cache, key)
			}
		}
		if len(c.cache) >= cveLookupCacheEntries {
			for key := range c.cache {
				delete(c.cache, key)
				break
			}
		}
	}
	c.cache[id] = cveLookupEntry{body: string(body), expiresAt: c.now().Add(c.ttl)}
	c.mu.Unlock()
	return string(body), nil
}

// lookupCPEVia asks NVD for CVEs whose applicability contains this exact CPE
// name. Product/version candidates come only from passive scan metadata; target
// addresses and URLs are never part of this request.
func (c *cveLookupClient) lookupCPEVia(ctx context.Context, cpe, baseURL, proxy, caCert string) (string, error) {
	var valid bool
	cpe, valid = normalizeExactVersionCPE(cpe)
	if !valid {
		return "", errors.New("CVE product lookup requires a versioned CPE 2.3 name")
	}
	if c == nil || c.httpClient == nil {
		return "", errors.New("CVE product lookup is unavailable while ARTEX is offline")
	}
	if strings.TrimSpace(baseURL) == "" {
		baseURL = cveLookupNVDBaseURL
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", errors.New("CVE product lookup endpoint is invalid")
	}
	query := parsed.Query()
	query.Set("cpeName", cpe)
	query.Set("resultsPerPage", "20")
	parsed.RawQuery = query.Encode()
	requestURL := parsed.String()
	if result := intercept.GateRenderedURL(ctx, "cve_lookup", requestURL); result.Code != "" {
		message := "CVE product lookup blocked by task target policy (" + result.Code + ")"
		if result.Reason != "" {
			message += ": " + result.Reason
		}
		return "", errors.New(message)
	}
	if SandboxRequired() {
		policyCtx, cancel := context.WithTimeout(ctx, cveLookupTimeout)
		defer cancel()
		policy := SandboxEgressPolicy(policyCtx)
		if policy == nil {
			return "", errors.New("CVE product lookup blocked by task sandbox egress policy: missing task policy")
		}
		if err := policy.CheckURL(policyCtx, requestURL); err != nil {
			if errors.Is(err, sandbox.ErrEgressDNS) {
				return "", errors.New("CVE product lookup could not resolve the NVD host")
			}
			return "", fmt.Errorf("CVE product lookup blocked by task sandbox egress policy: %w", err)
		}
	}
	cacheKey := "CPE:" + strings.ToLower(cpe)
	now := c.now()
	c.mu.Lock()
	if cached, ok := c.cache[cacheKey]; ok {
		if now.Before(cached.expiresAt) {
			c.mu.Unlock()
			return cached.body, nil
		}
		delete(c.cache, cacheKey)
	}
	c.mu.Unlock()
	if err := c.waitForNVDSlot(ctx); err != nil {
		return "", err
	}
	requestCtx, cancel := context.WithTimeout(ctx, cveLookupTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, requestURL, nil)
	if err != nil {
		return "", errors.New("CVE product lookup request could not be prepared")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "ARTEX-cve-product-lookup")
	if proxy != "" && caCert != "" && !SandboxRequired() {
		proxy = RecordingProxyTaskURLFor(proxy, recordingProxyTaskID(ctx, nil), false)
	}
	requestClient, closeTransport, err := c.requestClient(requestCtx, proxy, caCert)
	if err != nil {
		return "", err
	}
	defer closeTransport()
	type fetchedRecord struct {
		status int
		body   []byte
	}
	fetched, err := egress.Do(egress.Current(), requestCtx, request.URL, func() (*fetchedRecord, error) {
		response, err := requestClient.Do(request)
		if err != nil {
			if errors.Is(err, sandbox.ErrEgressDNS) {
				return nil, errors.New("CVE product lookup could not resolve the NVD host")
			}
			if code, blocked := intercept.IsTargetBlocked(err); blocked {
				return nil, fmt.Errorf("CVE product lookup blocked by task target policy (%s): %s", code, err.Error())
			}
			if strings.Contains(err.Error(), "sandbox cve_lookup blocked") {
				return nil, fmt.Errorf("CVE product lookup blocked by task sandbox egress policy: %s", err.Error())
			}
			return nil, errors.New("CVE product lookup is unavailable (offline or upstream error)")
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, c.maxBytes+1))
		if err != nil {
			return nil, errors.New("CVE product lookup response could not be read")
		}
		if int64(len(body)) > c.maxBytes {
			return nil, fmt.Errorf("CVE product lookup response exceeded the %d byte limit", c.maxBytes)
		}
		return &fetchedRecord{status: response.StatusCode, body: body}, nil
	})
	if err != nil {
		return "", err
	}
	if fetched.status != http.StatusOK {
		return "", fmt.Errorf("CVE product lookup is unavailable: NVD returned HTTP %d", fetched.status)
	}
	var response struct {
		TotalResults    int               `json:"totalResults"`
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(fetched.body, &response); err != nil || response.Vulnerabilities == nil {
		return "", errors.New("CVE product lookup returned an invalid NVD response")
	}
	if len(response.Vulnerabilities) == 0 {
		return "", fmt.Errorf("NVD has no exact CPE matches for %s", cpe)
	}
	compact := compactNVDVulnerabilities(response.Vulnerabilities)
	if len(compact) == 0 {
		return "", errors.New("CVE product lookup returned no valid CVE records")
	}
	body, err := json.Marshal(map[string]any{
		"source": "NVD", "match_type": "exact CPE name", "cpe": cpe,
		"total_results": response.TotalResults, "results_returned": len(compact),
		"unconfirmed_leads": true, "vulnerabilities": compact,
	})
	if err != nil {
		return "", errors.New("CVE product lookup response could not be encoded")
	}
	c.mu.Lock()
	if len(c.cache) >= cveLookupCacheEntries {
		for key, cached := range c.cache {
			if !now.Before(cached.expiresAt) {
				delete(c.cache, key)
			}
		}
		if len(c.cache) >= cveLookupCacheEntries {
			for key := range c.cache {
				delete(c.cache, key)
				break
			}
		}
	}
	c.cache[cacheKey] = cveLookupEntry{body: string(body), expiresAt: c.now().Add(c.ttl)}
	c.mu.Unlock()
	return string(body), nil
}

func (c *cveLookupClient) waitForNVDSlot(ctx context.Context) error {
	c.mu.Lock()
	delay := c.nvdDelay
	now := c.now()
	wait := c.nvdNext.Sub(now)
	if wait < 0 {
		wait = 0
	}
	if c.nvdNext.Before(now) {
		c.nvdNext = now.Add(delay)
	} else {
		c.nvdNext = c.nvdNext.Add(delay)
	}
	c.mu.Unlock()
	if wait == 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errors.New("CVE product lookup was canceled while waiting for the NVD request interval")
	case <-timer.C:
		return nil
	}
}

type nvdLead struct {
	CVEID       string  `json:"cve_id"`
	Published   string  `json:"published,omitempty"`
	Description string  `json:"description,omitempty"`
	CVSSVersion string  `json:"cvss_version,omitempty"`
	Score       float64 `json:"score,omitempty"`
	Severity    string  `json:"severity,omitempty"`
}

func compactNVDVulnerabilities(rawItems []json.RawMessage) []nvdLead {
	out := make([]nvdLead, 0, len(rawItems))
	for _, raw := range rawItems {
		var item struct {
			CVE struct {
				ID           string `json:"id"`
				Published    string `json:"published"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					V31 []struct {
						CVSSData struct {
							Version      string  `json:"version"`
							BaseScore    float64 `json:"baseScore"`
							BaseSeverity string  `json:"baseSeverity"`
						} `json:"cvssData"`
					} `json:"cvssMetricV31"`
					V30 []struct {
						CVSSData struct {
							Version      string  `json:"version"`
							BaseScore    float64 `json:"baseScore"`
							BaseSeverity string  `json:"baseSeverity"`
						} `json:"cvssData"`
					} `json:"cvssMetricV30"`
					V2 []struct {
						CVSSData struct {
							Version   string  `json:"version"`
							BaseScore float64 `json:"baseScore"`
						} `json:"cvssData"`
						BaseSeverity string `json:"baseSeverity"`
					} `json:"cvssMetricV2"`
				} `json:"metrics"`
			} `json:"cve"`
		}
		if json.Unmarshal(raw, &item) != nil || strings.TrimSpace(item.CVE.ID) == "" {
			continue
		}
		lead := nvdLead{CVEID: item.CVE.ID, Published: item.CVE.Published}
		for _, description := range item.CVE.Descriptions {
			if description.Lang == "en" {
				lead.Description = truncateNVDDescription(description.Value, 800)
				break
			}
		}
		if len(item.CVE.Metrics.V31) > 0 {
			metric := item.CVE.Metrics.V31[0].CVSSData
			lead.CVSSVersion, lead.Score, lead.Severity = metric.Version, metric.BaseScore, metric.BaseSeverity
		} else if len(item.CVE.Metrics.V30) > 0 {
			metric := item.CVE.Metrics.V30[0].CVSSData
			lead.CVSSVersion, lead.Score, lead.Severity = metric.Version, metric.BaseScore, metric.BaseSeverity
		} else if len(item.CVE.Metrics.V2) > 0 {
			metric := item.CVE.Metrics.V2[0]
			lead.CVSSVersion, lead.Score, lead.Severity = metric.CVSSData.Version, metric.CVSSData.BaseScore, metric.BaseSeverity
		}
		out = append(out, lead)
	}
	return out
}

func truncateNVDDescription(value string, maxBytes int) string {
	value = strings.TrimSpace(value)
	if len(value) <= maxBytes {
		return value
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut] + "…"
}

func isExactVersionCPE23(cpe string) bool {
	parts := strings.Split(cpe, ":")
	if len(parts) != 13 || parts[0] != "cpe" || parts[1] != "2.3" || (parts[2] != "a" && parts[2] != "o" && parts[2] != "h") {
		return false
	}
	for _, part := range parts[2:] {
		if part == "" || strings.ContainsAny(part, " \t\r\n") {
			return false
		}
	}
	for _, part := range parts[3:6] {
		if part == "*" || part == "-" {
			return false
		}
	}
	return true
}

func normalizeExactVersionCPE(raw string) (string, bool) {
	cpe := strings.TrimSpace(raw)
	if isExactVersionCPE23(cpe) {
		return cpe, true
	}
	if !strings.HasPrefix(cpe, "cpe:/") {
		return "", false
	}
	parts := strings.Split(strings.TrimPrefix(cpe, "cpe:/"), ":")
	if len(parts) < 4 || len(parts) > 11 {
		return "", false
	}
	for i := range parts {
		decoded, err := url.PathUnescape(parts[i])
		if err != nil || decoded == "" || strings.ContainsAny(decoded, " \t\r\n") {
			return "", false
		}
		parts[i] = decoded
	}
	for len(parts) < 11 {
		parts = append(parts, "*")
	}
	converted := "cpe:2.3:" + strings.Join(parts, ":")
	if !isExactVersionCPE23(converted) {
		return "", false
	}
	return converted, true
}

func (t *ToolSet) cveLookup() actool.CoreTool {
	assetCPEs := func(_ context.Context, assetID int64) ([]string, error) {
		if t.as == nil {
			return nil, errors.New("asset-scoped CVE lookup is unavailable: asset store is not initialized")
		}
		assets, err := t.as.GetByIDsInScope(t.taskID, []int64{assetID})
		if err != nil {
			return nil, errors.New("asset-scoped CVE lookup failed to read in-scope asset metadata")
		}
		if len(assets) == 0 {
			return nil, errors.New("asset is not available in this task's scope")
		}
		return exactVersionCPEs(assets[0].OpenPorts), nil
	}
	return cveLookupToolVia(defaultCVELookupClient(), t.proxyAddr, t.proxyCACert, assetCPEs)
}

func cveLookupTool(client *cveLookupClient) actool.CoreTool {
	return cveLookupToolVia(client, "", "", nil)
}

func cveLookupToolVia(client *cveLookupClient, proxy, caCert string, assetCPEs func(context.Context, int64) ([]string, error)) actool.CoreTool {
	return readTool("cve_lookup", "Look up an exact CVE ID in CISA Vulnrichment, or passively check an in-scope asset's versioned CPEs against NVD. The CPE lookup uses exact versioned CPE matches only and returns unconfirmed leads; never create a confirmed finding from a version match. Asset-based lookup only reads metadata for an asset inside this task's scope. Requests send the CVE ID or CPE string only, never target hosts, URLs, IP addresses, or asset data. Successful results are cached locally for 15 minutes; NVD requests are spaced six seconds apart and have a five-second HTTP timeout after task target and sandbox authorization checks.", obj(map[string]any{
		"cve_id":   str("exact CVE identifier, for example CVE-2025-1234 (use this or asset_id)"),
		"asset_id": intp("in-scope asset id with passive versioned CPE data (use this or cve_id)"),
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var input struct {
			CVEID   string `json:"cve_id"`
			AssetID int64  `json:"asset_id"`
		}
		if err := json.Unmarshal(in, &input); err != nil {
			return framedCVELookupError(errors.New("invalid CVE lookup input")), nil
		}
		if strings.TrimSpace(input.CVEID) != "" && input.AssetID > 0 {
			return framedCVELookupError(errors.New("provide either cve_id or asset_id, not both")), nil
		}
		if strings.TrimSpace(input.CVEID) != "" {
			record, err := client.lookupVia(ctx, input.CVEID, proxy, caCert)
			if err != nil {
				return framedCVELookupError(err), nil
			}
			env := newDataEnvelope()
			return cveLookupResult(env, input.CVEID, record), nil
		}
		if input.AssetID <= 0 {
			return framedCVELookupError(errors.New("provide cve_id or a positive in-scope asset_id")), nil
		}
		if assetCPEs == nil {
			return framedCVELookupError(errors.New("asset-scoped CVE lookup is unavailable in this context")), nil
		}
		cpes, err := assetCPEs(ctx, input.AssetID)
		if err != nil {
			return framedCVELookupError(err), nil
		}
		if len(cpes) == 0 {
			return framedCVELookupError(errors.New("the in-scope asset has no versioned CPE metadata; no CVE lookup was sent")), nil
		}
		if len(cpes) > 8 {
			cpes = cpes[:8]
		}
		results := make([]json.RawMessage, 0, len(cpes))
		for _, cpe := range cpes {
			record, err := client.lookupCPEVia(ctx, cpe, cveLookupNVDBaseURL, proxy, caCert)
			if err != nil {
				if strings.Contains(err.Error(), "no exact CPE matches") {
					continue
				}
				return framedCVELookupError(err), nil
			}
			results = append(results, json.RawMessage(record))
		}
		if len(results) == 0 {
			return framedCVELookupError(errors.New("NVD has no CVE records for the asset's exact versioned CPEs")), nil
		}
		value, err := json.Marshal(map[string]any{"source": "NVD", "unconfirmed_leads": true, "asset_id": input.AssetID, "matches": results})
		if err != nil {
			return framedCVELookupError(errors.New("CVE product lookup response could not be encoded")), nil
		}
		env := newDataEnvelope()
		rendered := env.intro() + "\n\n" + env.wrap("cve_lookup", string(value))
		if len(rendered) > cveLookupMaxRenderedBytes {
			return actool.Errorf(env.intro() + "\n\n" + env.wrap("cve_lookup_status", "NVD results exceed the safe agent output size")), nil
		}
		return actool.Text(rendered), nil
	})
}

func exactVersionCPEs(ports []map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	for _, port := range ports {
		values, ok := port["cpe"].([]any)
		if !ok {
			if cpeValues, ok := port["cpe"].([]string); ok {
				for _, cpe := range cpeValues {
					cpe, valid := normalizeExactVersionCPE(cpe)
					if valid && !seen[cpe] {
						seen[cpe] = true
						out = append(out, cpe)
					}
				}
			}
			continue
		}
		for _, value := range values {
			cpe, ok := value.(string)
			if !ok {
				continue
			}
			cpe, valid := normalizeExactVersionCPE(cpe)
			if valid && !seen[cpe] {
				seen[cpe] = true
				out = append(out, cpe)
			}
		}
	}
	return out
}

func cveLookupResult(env dataEnvelope, cveID, record string) actool.Result {
	render := func(value string) string {
		return env.intro() + "\n\n" + env.wrap("cve_lookup", value)
	}
	if len(record) <= cveLookupMaxToolRecordBytes {
		if rendered := render(record); len(rendered) <= cveLookupMaxRenderedBytes {
			return actool.Text(rendered)
		}
	}
	summary, _ := json.Marshal(map[string]any{
		"cve_id":           strings.ToUpper(strings.TrimSpace(cveID)),
		"record_included":  false,
		"record_byte_size": len(record),
		"reason":           "record exceeds the safe agent output size",
	})
	return actool.Text(render(string(summary)))
}

func framedCVELookupError(err error) actool.Result {
	env := newDataEnvelope()
	return actool.Errorf(env.intro() + "\n\n" + env.wrap("cve_lookup_status", err.Error()))
}
