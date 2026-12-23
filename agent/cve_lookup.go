package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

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
	cveLookupBaseURL            = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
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
		cache:       make(map[string]cveLookupEntry),
	}
}

func (c *cveLookupClient) requestClient(ctx context.Context) (*http.Client, func()) {
	if !c.policyAware {
		return c.httpClient, func() {}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	_, scoped := intercept.TargetScopeFromContext(ctx)
	dial := intercept.PinnedDialer("cve_lookup", scoped)
	if SandboxRequired() {
		policyFn := func(callCtx context.Context) *sandbox.EgressPolicy {
			if _, ok := SandboxRunInfoFromContext(callCtx); ok {
				return SandboxEgressPolicy(callCtx)
			}
			return SandboxEgressPolicy(ctx)
		}
		dial = sandboxScopeDialContextDynamic("cve_lookup", policyFn, "", dial)
	}
	transport.DialContext = dial
	client := *c.httpClient
	client.Transport = transport
	return &client, transport.CloseIdleConnections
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
	id, path, err := normalizeCVELookupID(rawID)
	if err != nil {
		return "", err
	}
	if c == nil || c.httpClient == nil || c.baseURL == "" {
		return "", errors.New("CVE lookup is unavailable while ARTEX is offline")
	}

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

	requestURL := c.baseURL + "/" + path
	if result := intercept.GateRenderedURL(ctx, "cve_lookup", requestURL); result.Code != "" {
		return "", errors.New("CVE lookup is blocked by task target policy")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return "", errors.New("CVE lookup request could not be prepared")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "ARTEX-cve-lookup")
	requestClient, closeTransport := c.requestClient(ctx)
	defer closeTransport()
	response, err := requestClient.Do(request)
	if err != nil {
		return "", errors.New("CVE lookup is unavailable (offline or upstream error)")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("%s was not found in CISA Vulnrichment", id)
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("CVE lookup is unavailable: CISA Vulnrichment returned HTTP %d", response.StatusCode)
	}

	limited := io.LimitReader(response.Body, c.maxBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return "", errors.New("CVE lookup response could not be read")
	}
	if int64(len(body)) > c.maxBytes {
		return "", fmt.Errorf("CVE lookup response exceeded the %d byte limit", c.maxBytes)
	}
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

func (t *ToolSet) cveLookup() actool.CoreTool {
	return cveLookupTool(defaultCVELookupClient())
}

func cveLookupTool(client *cveLookupClient) actool.CoreTool {
	return readTool("cve_lookup", "Look up one exact CVE ID in CISA Vulnrichment. Fetches only the requested public CVE record over HTTPS and caches successful results locally for 15 minutes. Outbound access follows the task's target and network policies. It does not send target hosts, URLs, IP addresses, or asset data. Results are reference material, not proof that a target is affected.", obj(map[string]any{
		"cve_id": str("exact CVE identifier, for example CVE-2025-1234"),
	}, "cve_id"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var input struct {
			CVEID string `json:"cve_id"`
		}
		if err := json.Unmarshal(in, &input); err != nil {
			return framedCVELookupError(errors.New("invalid CVE lookup input")), nil
		}
		record, err := client.lookup(ctx, input.CVEID)
		if err != nil {
			return framedCVELookupError(err), nil
		}
		env := newDataEnvelope()
		return cveLookupResult(env, input.CVEID, record), nil
	})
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
