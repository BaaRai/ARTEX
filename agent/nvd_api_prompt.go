package agent

import "strings"

const nvdAPI20Endpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// nvdAPIGuidanceRules tells agents that can query CVE databases to use the
// current NVD REST API. The endpoint can change without editing every seeded
// prompt body, and the code-owned tail survives operator overrides.
const nvdAPIGuidanceRules = `CVE database access (code-owned):
- When querying the National Vulnerability Database, use the REST 2.0 endpoint ` + nvdAPI20Endpoint + `. The 1.0 endpoint is deprecated and can reject requests.`

func nvdAPIGuidanceTail(body string) string {
	if strings.Contains(body, nvdAPI20Endpoint) || strings.Contains(body, nvdAPIGuidanceRules) {
		return ""
	}
	return "\n\n" + nvdAPIGuidanceRules
}
