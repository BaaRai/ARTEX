package vulnfeed

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// nvdResponse is the NVD REST API 2.0 envelope. The retired cves/1.0 endpoint
// and the v1 keyword parameter are not used: they return HTTP 403/404, which
// agent/cve_guidance.go already tells workers.
type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Value string `json:"value"`
				Lang  string `json:"lang"`
			} `json:"descriptions"`
			Metrics struct {
				CVSSMetricV31 []struct {
					CVSSData struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
				CVSSMetricV40 []struct {
					CVSSData struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
				} `json:"cvssMetricV40"`
			} `json:"metrics"`
			Configurations []struct {
				Nodes []struct {
					CPEMatch []struct {
						Criteria   string `json:"criteria"`
						Vulnerable bool   `json:"vulnerable"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// NVDMaxResultsPerQuery bounds one query. NVD pages at 2000; a matcher only
// needs enough to recognise the product, and a smaller page keeps the response
// under the client cap and the run fast.
const NVDMaxResultsPerQuery = 40

// SearchNVDByCPE queries NVD for vulnerabilities matching a CPE string. This
// is the query that covers the appliance and network-service space OSV does not:
// verified against api.osv.dev, Fortinet CVE-2024-20684-family records such as
// CVE-2024-21762 return "Vulnerability not found" from OSV while NVD carries
// them with cpe:2.3:o:fortinet:fortios match criteria.
func (c *Client) SearchNVDByCPE(ctx context.Context, cpe string) ([]Advisory, error) {
	cpe = strings.TrimSpace(cpe)
	if cpe == "" {
		return nil, fmt.Errorf("vulnfeed: NVD CPE query needs a cpe")
	}
	query := encodeURLValues(
		"cpeName", cpe,
		"resultsPerPage", strconv.Itoa(NVDMaxResultsPerQuery),
	)
	return c.searchNVD(ctx, c.nvdSearchURL()+"?"+query)
}

// SearchNVDByKeyword queries NVD by free text, for a product or version string
// with no CPE. It is the fallback when a fingerprint gave a name and a version
// but no CPE.
func (c *Client) SearchNVDByKeyword(ctx context.Context, keyword string) ([]Advisory, error) {
	keyword = strings.TrimSpace(keyword)
	if keyword == "" {
		return nil, fmt.Errorf("vulnfeed: NVD keyword query needs a term")
	}
	query := encodeURLValues(
		"keywordSearch", keyword,
		"resultsPerPage", strconv.Itoa(NVDMaxResultsPerQuery),
	)
	return c.searchNVD(ctx, c.nvdSearchURL()+"?"+query)
}

func (c *Client) searchNVD(ctx context.Context, rawURL string) ([]Advisory, error) {
	var response nvdResponse
	if err := c.getJSON(ctx, rawURL, &response); err != nil {
		return nil, err
	}
	out := make([]Advisory, 0, len(response.Vulnerabilities))
	for _, item := range response.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(item.CVE.ID))
		if id == "" {
			continue
		}
		var vendor, product string
		var cpes []string
		for _, configuration := range item.CVE.Configurations {
			for _, node := range configuration.Nodes {
				for _, match := range node.CPEMatch {
					if !match.Vulnerable {
						continue
					}
					cpes = append(cpes, match.Criteria)
					if vendor == "" && product == "" {
						vendor, product = cpeVendorProduct(match.Criteria)
					}
				}
			}
		}
		var summary string
		for _, description := range item.CVE.Descriptions {
			if strings.EqualFold(strings.TrimSpace(description.Lang), "en") || summary == "" {
				summary = description.Value
				if strings.EqualFold(strings.TrimSpace(description.Lang), "en") {
					break
				}
			}
		}
		advisory := Advisory{
			CVEID:     id,
			Source:    SourceNVD,
			Published: parseTimestamp(item.CVE.Published),
			Modified:  parseTimestamp(item.CVE.LastModified),
			Vendor:    vendor,
			Product:   product,
			Summary:   capSummary(strings.TrimSpace(summary)),
			CPEs:      cleanList(cpes),
			Raw:       mustRaw(item.CVE),
		}
		// Prefer the v3.1 score because cvss/cvss.go scores v3.1 vectors; fall
		// back to v4.0 when a record only carries the newer metric.
		if len(item.CVE.Metrics.CVSSMetricV31) > 0 {
			advisory.CVSS = item.CVE.Metrics.CVSSMetricV31[0].CVSSData.BaseScore
			advisory.HasCVSS = true
		} else if len(item.CVE.Metrics.CVSSMetricV40) > 0 {
			advisory.CVSS = item.CVE.Metrics.CVSSMetricV40[0].CVSSData.BaseScore
			advisory.HasCVSS = true
		}
		out = append(out, advisory)
	}
	return out, nil
}

// cpeVendorProduct splits a CPE 2.3 formatted string into its vendor and product
// components: cpe:2.3:a:doramart:doracms:*:*:*:*:*:*:*:* yields doramart and
// doracms. It returns empty strings for anything that is not a 2.3 CPE.
func cpeVendorProduct(criteria string) (vendor, product string) {
	parts := strings.Split(strings.TrimSpace(criteria), ":")
	if len(parts) < 5 || parts[0] != "cpe" || parts[1] != "2.3" {
		return "", ""
	}
	return parts[3], parts[4]
}

// NVDQueryURL builds the NVD search URL for a keyword, exported so the panel
// can link a candidate straight to the record a worker would have to check.
func NVDQueryURL(keyword string) string {
	return defaultNVDSearchURL + "?" + encodeURLValues("keywordSearch", keyword)
}

// OSVQueryURL builds the OSV web lookup for a CVE id, for the same purpose.
func OSVQueryURL(cveID string) string {
	return defaultOSVBaseURL + "/vulns/" + url.PathEscape(cveID)
}
