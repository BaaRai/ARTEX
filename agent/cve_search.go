package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/vulnfeed"
	actool "github.com/Autumn-27/norma/tool"
)

const cveSearchDescription = "Search NVD for CVEs affecting a product, optionally narrowed by a version. Unlike cve_lookup, which needs an exact CVE ID, this takes a product or vendor name, so it is the tool to reach for when you know what a target runs but not which CVEs apply. It sends only the product and version strings given to it, never a target host, URL or IP address. Results are reference material: a hit is a hypothesis about the product, not proof the target is affected. Confirm with a negative control before reporting."

// cveSearch is the product-plus-version half of the CVE surface. cve_lookup fetches
// one record by exact id; this queries NVD REST 2.0 by keyword so a worker holding
// only a banner or a fingerprint can find candidate CVEs. It reuses the cve_lookup
// egress path, so the task's target and network policies apply unchanged, and the
// vulnfeed parsers, so the record shape matches what the runtime watcher stores.
//
// It is deliberately not in deferrableNoTargetBuiltins: cve_lookup is withheld by
// default because it is only useful with an id already in hand, whereas this is the
// proactive discovery tool and a worker that cannot see its schema cannot use it.
func (t *ToolSet) cveSearch() actool.CoreTool {
	return cveSearchToolVia(defaultCVELookupClient(), t.proxyAddr, t.proxyCACert)
}

func cveSearchToolVia(client *cveLookupClient, proxy, caCert string) actool.CoreTool {
	return readTool("cve_search", cveSearchDescription, obj(map[string]any{
		"product": str("product, vendor or package name to search for, for example fortios or lodash"),
		"version": str("optional version to narrow the search, for example 7.0.1"),
	}, "product"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		return cveSearchRun(ctx, in, client, proxy, caCert)
	})
}

// cveSearchRun is the tool body, split out so a test can call it without going
// through the actool wrapper.
func cveSearchRun(ctx context.Context, in json.RawMessage, client *cveLookupClient, proxy, caCert string) (actool.Result, error) {
	var input struct {
		Product string `json:"product"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(in, &input); err != nil {
		return framedCVESearchError(err), nil
	}
	product := strings.TrimSpace(input.Product)
	if product == "" {
		return framedCVESearchError(fmt.Errorf("product is required")), nil
	}
	httpClient, done, err := client.requestClient(ctx, proxy, caCert, "cve_search")
	if err != nil {
		return framedCVESearchError(err), nil
	}
	defer done()
	keyword := product
	if version := strings.TrimSpace(input.Version); version != "" {
		keyword = product + " " + version
	}
	advisories, err := cveSearchClientFor(client, httpClient).SearchNVDByKeyword(ctx, keyword)
	if err != nil {
		return framedCVESearchError(err), nil
	}
	return cveSearchResult(newDataEnvelope(), product, strings.TrimSpace(input.Version), advisories), nil
}

// cveSearchResult renders the hits, newest and worst first, and says plainly when
// the list was cut so a worker does not read an empty tail as "no other CVEs".
func cveSearchResult(env dataEnvelope, product, version string, advisories []vulnfeed.Advisory) actool.Result {
	render := func(value string) string {
		return env.intro() + "\n\n" + env.wrap("cve_search", value)
	}
	const maxItems = 20
	shown := advisories
	truncated := false
	if len(shown) > maxItems {
		shown = shown[:maxItems]
		truncated = true
	}
	items := make([]map[string]any, 0, len(shown))
	for _, a := range shown {
		item := map[string]any{"cve_id": a.CVEID}
		if a.Vendor != "" {
			item["vendor"] = a.Vendor
		}
		if a.Product != "" {
			item["product"] = a.Product
		}
		if a.HasCVSS {
			item["cvss"] = a.CVSS
		}
		if a.InKEV {
			item["in_kev"] = true
			if a.KEVDateAdded != "" {
				item["kev_date_added"] = a.KEVDateAdded
			}
		}
		if a.Summary != "" {
			item["summary"] = a.Summary
		}
		items = append(items, item)
	}
	payload, err := json.Marshal(map[string]any{
		"product":    product,
		"version":    version,
		"total":      len(advisories),
		"shown":      len(items),
		"truncated":  truncated,
		"advisories": items,
	})
	if err != nil {
		return framedCVESearchError(err)
	}
	if len(payload) > cveLookupMaxToolRecordBytes {
		payload = []byte(fmt.Sprintf(
			`{"product":%q,"version":%q,"total":%d,"truncated":true,"reason":"result exceeds the safe agent output size"}`,
			product, version, len(advisories)))
	}
	return actool.Text(render(string(payload)))
}

func framedCVESearchError(err error) actool.Result {
	env := newDataEnvelope()
	return actool.Errorf(env.intro() + "\n\n" + env.wrap("cve_search_status", err.Error()))
}

// cveSearchClientFor builds the feed client the search runs through, carrying the
// policy-aware HTTP client that cve_lookup's egress path produced.
func cveSearchClientFor(c *cveLookupClient, httpClient *http.Client) *vulnfeed.Client {
	vc := &vulnfeed.Client{HTTPClient: httpClient}
	if c != nil && c.nvdSearchURL != "" {
		vc.NVDSearchURL = c.nvdSearchURL
	}
	return vc
}
