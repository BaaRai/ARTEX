package vulnfeed

import (
	"context"
	"fmt"
	"strings"
)

// kevCatalog is the CISA Known Exploited Vulnerabilities catalogue as published
// at KEVCatalogURL. Verified shape: a top level object with catalogVersion,
// count, dateReleased, title and a vulnerabilities array.
type kevCatalog struct {
	CatalogVersion  string     `json:"catalogVersion"`
	Count           int        `json:"count"`
	DateReleased    string     `json:"dateReleased"`
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID                      string   `json:"cveID"`
	VendorProject              string   `json:"vendorProject"`
	Product                    string   `json:"product"`
	VulnerabilityName          string   `json:"vulnerabilityName"`
	DateAdded                  string   `json:"dateAdded"`
	ShortDescription           string   `json:"shortDescription"`
	RequiredAction             string   `json:"requiredAction"`
	DueDate                    string   `json:"dueDate"`
	KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
	CWEs                       []string `json:"cwes"`
}

// KEVResult is one catalogue fetch.
type KEVResult struct {
	// CatalogVersion is the catalogue's own version stamp (for example
	// "2026.12.30"), kept so a run can log what it saw without parsing dates.
	CatalogVersion string
	// Advisories carries one entry per catalogue row that had a usable CVE id.
	Advisories []Advisory
}

// FetchKEV downloads the CISA KEV catalogue and converts every row into an
// Advisory. KEV is the highest signal feed available here: it only lists
// vulnerabilities with known exploitation, and it names vendor and product
// directly, which is what an asset fingerprint has to be matched against.
//
// A row without a CVE id is skipped rather than stored, because the table is
// keyed on the id. The whole catalogue is returned even when a single row is
// unusable; the caller decides what to do with the rest.
func (c *Client) FetchKEV(ctx context.Context) (KEVResult, error) {
	var catalog kevCatalog
	if err := c.getJSON(ctx, c.kevCatalogURL(), &catalog); err != nil {
		return KEVResult{}, err
	}

	result := KEVResult{CatalogVersion: strings.TrimSpace(catalog.CatalogVersion)}
	result.Advisories = make([]Advisory, 0, len(catalog.Vulnerabilities))

	for _, entry := range catalog.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(entry.CVEID))
		if id == "" {
			continue
		}
		summary := entry.VulnerabilityName
		if detail := strings.TrimSpace(entry.ShortDescription); detail != "" {
			if summary != "" {
				summary += ". " + detail
			} else {
				summary = detail
			}
		}
		result.Advisories = append(result.Advisories, Advisory{
			CVEID:  id,
			Source: SourceKEV,
			// KEV states a release date only, so Published stays zero and
			// KEVDateAdded carries the date the catalogue added the row.
			Modified:          parseTimestamp(entry.DateAdded),
			Vendor:            strings.TrimSpace(entry.VendorProject),
			Product:           strings.TrimSpace(entry.Product),
			Summary:           capSummary(strings.TrimSpace(summary)),
			CWEs:              cleanList(entry.CWEs),
			InKEV:             true,
			KEVDateAdded:      strings.TrimSpace(entry.DateAdded),
			KEVRequiredAction: strings.TrimSpace(entry.RequiredAction),
			KEVRansomware:     strings.EqualFold(strings.TrimSpace(entry.KnownRansomwareCampaignUse), "Yes"),
			Raw:               mustRaw(entry),
		})
	}
	if len(catalog.Vulnerabilities) == 0 {
		return KEVResult{}, fmt.Errorf("vulnfeed: KEV catalogue at %s listed no vulnerabilities", c.kevCatalogURL())
	}
	return result, nil
}

// cleanList trims entries, drops empties and preserves order, so a feed that
// pads an array does not put blank strings in a TEXT[] column.
func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
