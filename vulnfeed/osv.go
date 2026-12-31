package vulnfeed

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// osvQueryRequest is the OSV /v1/query body. Ecosystems are the ones
// mcp/osv-intel/server.py already documents: npm, PyPI, Go, Maven, RubyGems,
// Packagist, Hex and crates.io. OSV has no coverage of appliance or network
// service CPEs, so it complements the NVD queries rather than replacing them.
type osvQueryRequest struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version,omitempty"`
}

type osvResponse struct {
	Vulns []osvVuln `json:"vulns"`
}

type osvVuln struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

// QueryOSV returns the known vulnerabilities for one package and version.
//
// An empty version asks for every advisory against the package, which is the
// right query when a fingerprint gave a product name with no version.
func (c *Client) QueryOSV(ctx context.Context, ecosystem, name, version string) ([]Advisory, error) {
	ecosystem = strings.TrimSpace(ecosystem)
	name = strings.TrimSpace(name)
	if ecosystem == "" || name == "" {
		return nil, fmt.Errorf("vulnfeed: OSV query needs an ecosystem and a package name")
	}
	var body osvQueryRequest
	body.Package.Name = name
	body.Package.Ecosystem = ecosystem
	body.Version = strings.TrimSpace(version)

	var response osvResponse
	if err := c.postJSON(ctx, c.osvBaseURL()+"/query", body, &response); err != nil {
		return nil, err
	}

	out := make([]Advisory, 0, len(response.Vulns))
	for _, vuln := range response.Vulns {
		id := strings.TrimSpace(vuln.ID)
		if id == "" {
			continue
		}
		advisory := Advisory{
			CVEID:     id,
			Source:    SourceOSV,
			Published: parseTimestamp(vuln.Published),
			Modified:  parseTimestamp(vuln.Modified),
			Vendor:    vuln.Affected[0].Package.Ecosystem,
			Product:   vuln.Affected[0].Package.Name,
			Summary:   capSummary(strings.TrimSpace(vuln.Summary)),
			Raw:       mustRaw(vuln),
		}
		// OSV aliases are the CVE ids; keep them as CWE-style identifiers so a
		// reviewer sees the canonical id next to the OSV id.
		advisory.CWEs = cleanList(vuln.Aliases)
		for _, severity := range vuln.Severity {
			if score := parseCVSSScore(severity.Score); score > 0 {
				advisory.CVSS = score
				advisory.HasCVSS = true
				break
			}
		}
		out = append(out, advisory)
	}
	return out, nil
}

// parseCVSSScore reads an OSV severity score. OSV publishes it as a string that
// is usually a CVSS vector rather than a number, so anything that is not a
// plain number yields zero and leaves HasCVSS unset.
func parseCVSSScore(score string) float64 {
	value, err := strconv.ParseFloat(strings.TrimSpace(score), 64)
	if err != nil {
		return 0
	}
	return value
}
