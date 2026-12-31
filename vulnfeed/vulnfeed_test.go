package vulnfeed

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serveJSON starts a server that replies with body to every request, and
// returns a Client pointed at it.
func serveJSON(t *testing.T, body string) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	client := NewClient()
	client.HTTPClient = srv.Client()
	return client, srv
}

func TestFetchKEVParsesCatalogue(t *testing.T) {
	// Shape taken from the live catalogue: a top level object with
	// catalogVersion and a vulnerabilities array whose rows carry cveID,
	// vendorProject, product, cwes and knownRansomwareCampaignUse.
	body := `{
      "catalogVersion": "2026.12.30",
      "count": 2,
      "dateReleased": "2026-12-30",
      "title": "CISA KEV",
      "vulnerabilities": [
        {
          "cveID": "cve-2026-107105",
          "vendorProject": "Trellix",
          "product": "Trellix HX Console",
          "vulnerabilityName": "Authentication Bypass",
          "dateAdded": "2026-12-30",
          "shortDescription": "Trellix HX Console contains an authentication bypass.",
          "requiredAction": "Apply mitigations",
          "dueDate": "2027-01-02",
          "knownRansomwareCampaignUse": "Yes",
          "cwes": ["CWE-288", "CWE-288", ""]
        },
        {"cveID": "  ", "vendorProject": "Skipped", "product": "Row"}
      ]
    }`
	client, srv := serveJSON(t, body)
	client.KEVCatalogURL = srv.URL

	result, err := client.FetchKEV(context.Background())
	if err != nil {
		t.Fatalf("FetchKEV: %v", err)
	}
	if result.CatalogVersion != "2026.12.30" {
		t.Errorf("CatalogVersion = %q, want 2026.12.30", result.CatalogVersion)
	}
	// The row with a blank cveID is skipped, not stored.
	if len(result.Advisories) != 1 {
		t.Fatalf("got %d advisories, want 1", len(result.Advisories))
	}
	got := result.Advisories[0]
	if got.CVEID != "CVE-2026-107105" {
		t.Errorf("CVEID = %q, want the upper-cased id", got.CVEID)
	}
	if got.Source != SourceKEV {
		t.Errorf("Source = %q, want kev", got.Source)
	}
	if !got.InKEV || !got.KEVRansomware {
		t.Errorf("InKEV = %v, KEVRansomware = %v, want both true", got.InKEV, got.KEVRansomware)
	}
	if got.KEVDateAdded != "2026-12-30" {
		t.Errorf("KEVDateAdded = %q, want 2026-12-30", got.KEVDateAdded)
	}
	// Duplicates and the empty entry are dropped.
	if len(got.CWEs) != 1 || got.CWEs[0] != "CWE-288" {
		t.Errorf("CWEs = %v, want [CWE-288]", got.CWEs)
	}
	if !strings.Contains(got.Summary, "Authentication Bypass") || !strings.Contains(got.Summary, "authentication bypass.") {
		t.Errorf("Summary = %q, want both the name and the description", got.Summary)
	}
	if !got.Published.IsZero() {
		t.Errorf("Published = %v, want zero: KEV states a release date only", got.Published)
	}
	if !got.Modified.IsZero() && got.Modified.Year() != 2026 {
		t.Errorf("Modified = %v, want the dateAdded parsed", got.Modified)
	}
}

func TestFetchKEVRejectsEmptyCatalogue(t *testing.T) {
	client, srv := serveJSON(t, `{"catalogVersion":"2026.12.30","vulnerabilities":[]}`)
	client.KEVCatalogURL = srv.URL

	if _, err := client.FetchKEV(context.Background()); err == nil {
		t.Fatal("an empty catalogue should be an error, not a silent success")
	}
}

func TestRecentCVEListCommitsStopsAtCursor(t *testing.T) {
	commits := `[
      {"sha":"newsha","commit":{"author":{"date":"2026-12-31T02:31:23Z"},"message":"28 changes"}},
      {"sha":"oldsha","commit":{"author":{"date":"2026-12-31T02:21:48Z"},"message":"2 changes"}}
    ]`
	detail := `{"files":[
      {"filename":"cves/2026/162xxx/CVE-2026-162558.json","status":"added"},
      {"filename":"README.md","status":"modified"}
    ]}`

	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/commits/"):
			_, _ = io.WriteString(w, detail)
		case r.URL.Path == "/api/commits":
			_, _ = io.WriteString(w, commits)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	client := NewClient()
	client.HTTPClient = srv.Client()
	client.CVEListAPI = srv.URL + "/api"

	got, err := client.RecentCVEListCommits(context.Background(), 10, "oldsha")
	if err != nil {
		t.Fatalf("RecentCVEListCommits: %v", err)
	}
	if len(got) != 1 || got[0].SHA != "newsha" {
		t.Fatalf("got %+v, want only the commit newer than the cursor", got)
	}
	// The non-CVE file is filtered out.
	if len(got[0].Records) != 1 || got[0].Records[0] != "cves/2026/162xxx/CVE-2026-162558.json" {
		t.Errorf("Records = %v, want only the CVE json path", got[0].Records)
	}
	if got[0].Date.IsZero() {
		t.Error("Date should be parsed from the commit author date")
	}
}

func TestFetchCVEListRecord(t *testing.T) {
	// Shape taken from a live cvelistV5 record: cveMetadata carries the id and
	// publication date, containers.cna carries affected with vendor, product and
	// cpes, and metrics keyed by CVSS version.
	record := `{
      "dataType": "CVE Record",
      "cveMetadata": {
        "cveId": "CVE-2026-162558",
        "state": "PUBLISHED",
        "datePublished": "2026-12-30T15:05:25.145Z"
      },
      "containers": {
        "cna": {
          "affected": [
            {"vendor":"doramart","product":"DoraCMS","cpes":["cpe:2.3:a:doramart:doracms:*:*:*:*:*:*:*:*"],"versions":[{"version":"1.1.0","status":"affected"}]}
          ],
          "descriptions": [{"lang":"en","value":"DoraCMS Message users.js cross site scripting"}],
          "metrics": [
            {"cvssV3_1":{"baseScore":6.1},"format":"CVSS"},
            {"cvssV4_0":{"baseScore":5.1},"format":"CVSS","scenarios":[{"lang":"en","value":"GENERAL"}]}
          ]
        }
      }
    }`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "CVE-2026-162558.json") {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, record)
	}))
	t.Cleanup(srv.Close)

	client := NewClient()
	client.HTTPClient = srv.Client()
	client.CVEListRaw = srv.URL + "/raw"

	advisory, ok, err := client.FetchCVEListRecord(context.Background(), "sha123", "cves/2026/162xxx/CVE-2026-162558.json")
	if err != nil {
		t.Fatalf("FetchCVEListRecord: %v", err)
	}
	if !ok {
		t.Fatal("a PUBLISHED record should be returned")
	}
	if advisory.CVEID != "CVE-2026-162558" || advisory.Source != SourceCVEList {
		t.Errorf("got %q from %q", advisory.CVEID, advisory.Source)
	}
	if advisory.Vendor != "doramart" || advisory.Product != "DoraCMS" {
		t.Errorf("vendor/product = %q/%q, want doramart/DoraCMS", advisory.Vendor, advisory.Product)
	}
	if len(advisory.CPEs) != 1 {
		t.Errorf("CPEs = %v, want one entry", advisory.CPEs)
	}
	// The higher of the two metric scores is the one a reviewer would quote.
	if !advisory.HasCVSS || advisory.CVSS != 6.1 {
		t.Errorf("CVSS = %v (has=%v), want 6.1", advisory.CVSS, advisory.HasCVSS)
	}
	if advisory.Published.Year() != 2026 {
		t.Errorf("Published = %v, want the datePublished", advisory.Published)
	}
	if len(advisory.Raw) == 0 {
		t.Error("Raw should carry the feed record")
	}
}

func TestFetchCVEListRecordSkipsRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"cveMetadata":{"cveId":"CVE-2026-1","state":"REJECTED"},"containers":{"cna":{}}}`)
	}))
	t.Cleanup(srv.Close)

	client := NewClient()
	client.HTTPClient = srv.Client()
	client.CVEListRaw = srv.URL

	advisory, ok, err := client.FetchCVEListRecord(context.Background(), "sha", "cves/2026/001xxx/CVE-2026-1.json")
	if err != nil {
		t.Fatalf("FetchCVEListRecord: %v", err)
	}
	if ok || advisory.CVEID != "" {
		t.Errorf("a REJECTED record should be skipped, got %+v", advisory)
	}
}

func TestSearchNVDByCPE(t *testing.T) {
	response := `{
      "totalResults": 1,
      "vulnerabilities": [
        {"cve": {
          "id": "cve-2024-21762",
          "published": "2024-02-09T18:15:00.000",
          "lastModified": "2024-02-15T17:00:00.000",
          "descriptions": [{"lang":"en","value":"Out-of-bounds write in Fortinet FortiSSLVPN"}],
          "metrics": {"cvssMetricV31":[{"cvssData":{"baseScore":9.6}}]},
          "configurations": [{"nodes":[{"cpeMatch":[
            {"criteria":"cpe:2.3:o:fortinet:fortios:7.2.0:*:*:*:*:*:*:*","vulnerable":true},
            {"criteria":"cpe:2.3:o:fortinet:fortios:7.4.0:*:*:*:*:*:*:*","vulnerable":false}
          ]}]}]
        }}
      ]
    }`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cpeName") == "" {
			t.Errorf("expected a cpeName query parameter, got %q", r.URL.RawQuery)
		}
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)

	client := NewClient()
	client.HTTPClient = srv.Client()
	client.NVDSearchURL = srv.URL

	got, err := client.SearchNVDByCPE(context.Background(), "cpe:2.3:o:fortinet:fortios:7.2.0:*:*:*:*:*:*:*")
	if err != nil {
		t.Fatalf("SearchNVDByCPE: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d advisories, want 1", len(got))
	}
	advisory := got[0]
	if advisory.CVEID != "CVE-2024-21762" || advisory.Source != SourceNVD {
		t.Errorf("got %q from %q", advisory.CVEID, advisory.Source)
	}
	// Vendor and product come from the vulnerable CPE, not the non-vulnerable one.
	if advisory.Vendor != "fortinet" || advisory.Product != "fortios" {
		t.Errorf("vendor/product = %q/%q, want fortinet/fortios", advisory.Vendor, advisory.Product)
	}
	if len(advisory.CPEs) != 1 {
		t.Errorf("CPEs = %v, want only the vulnerable match", advisory.CPEs)
	}
	if !advisory.HasCVSS || advisory.CVSS != 9.6 {
		t.Errorf("CVSS = %v (has=%v), want 9.6", advisory.CVSS, advisory.HasCVSS)
	}
}

func TestSearchNVDByKeyword(t *testing.T) {
	response := `{
      "totalResults": 2,
      "vulnerabilities": [
        {"cve": {
          "id": "cve-2024-21762",
          "published": "2024-02-09T18:15:00.000",
          "descriptions": [{"lang":"en","value":"Out-of-bounds write in Fortinet FortiSSLVPN"}],
          "metrics": {"cvssMetricV31":[{"cvssData":{"baseScore":9.6}}]},
          "configurations": [{"nodes":[{"cpeMatch":[
            {"criteria":"cpe:2.3:o:fortinet:fortios:7.2.0:*:*:*:*:*:*:*","vulnerable":true}
          ]}]}]
        }},
        {"cve": {
          "id": "CVE-2021-43080",
          "descriptions": [{"lang":"en","value":"Fortinet FortiOS out-of-bounds write"}],
          "metrics": {"cvssMetricV31":[{"cvssData":{"baseScore":4.6}}]}
        }}
      ]
    }`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("keywordSearch"); q != "fortios 7.2" {
			t.Errorf("keywordSearch = %q, want %q", q, "fortios 7.2")
		}
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)

	client := NewClient()
	client.HTTPClient = srv.Client()
	client.NVDSearchURL = srv.URL

	got, err := client.SearchNVDByKeyword(context.Background(), "fortios 7.2")
	if err != nil {
		t.Fatalf("SearchNVDByKeyword: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d advisories, want 2", len(got))
	}
	if got[0].CVEID != "CVE-2024-21762" || got[0].Vendor != "fortinet" || got[0].Product != "fortios" {
		t.Errorf("first advisory = %q %q/%q", got[0].CVEID, got[0].Vendor, got[0].Product)
	}
	// A hit with no CPE criteria is still returned, with vendor and product empty
	// rather than dropped: a keyword search is a hypothesis list, not a match.
	if got[1].CVEID != "CVE-2021-43080" || got[1].Vendor != "" || got[1].Product != "" {
		t.Errorf("second advisory = %q %q/%q", got[1].CVEID, got[1].Vendor, got[1].Product)
	}
	if !got[1].HasCVSS || got[1].CVSS != 4.6 {
		t.Errorf("second CVSS = %v (has=%v), want 4.6", got[1].CVSS, got[1].HasCVSS)
	}
}

func TestSearchNVDByKeywordNeedsATerm(t *testing.T) {
	client := NewClient()
	if _, err := client.SearchNVDByKeyword(context.Background(), "   "); err == nil {
		t.Fatal("a blank keyword query was accepted")
	}
}

func TestQueryOSV(t *testing.T) {
	response := `{
      "vulns": [
        {"id":"GHSA-p6mc-m468-83gg","aliases":["CVE-2021-23337"],"summary":"Command injection in lodash",
         "published":"2021-02-15T00:00:00Z","severity":[{"type":"CVSS_V3","score":"7.2"}],
         "affected":[{"package":{"name":"lodash","ecosystem":"npm"}}]}
      ]
    }`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/query") {
			t.Errorf("expected POST /query, got %s %s", r.Method, r.URL.Path)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		pkg, _ := body["package"].(map[string]any)
		if pkg == nil || pkg["name"] != "lodash" || pkg["ecosystem"] != "npm" {
			t.Errorf("unexpected package in request body: %v", body["package"])
		}
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)

	client := NewClient()
	client.HTTPClient = srv.Client()
	client.OSVBaseURL = srv.URL

	got, err := client.QueryOSV(context.Background(), "npm", "lodash", "4.17.20")
	if err != nil {
		t.Fatalf("QueryOSV: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d advisories, want 1", len(got))
	}
	advisory := got[0]
	if advisory.CVEID != "GHSA-p6mc-m468-83gg" || advisory.Source != SourceOSV {
		t.Errorf("got %q from %q", advisory.CVEID, advisory.Source)
	}
	// OSV aliases are the CVE ids.
	if len(advisory.CWEs) != 1 || advisory.CWEs[0] != "CVE-2021-23337" {
		t.Errorf("aliases = %v, want [CVE-2021-23337]", advisory.CWEs)
	}
	if advisory.Product != "lodash" || advisory.Vendor != "npm" {
		t.Errorf("vendor/product = %q/%q, want npm/lodash", advisory.Vendor, advisory.Product)
	}
	if !advisory.HasCVSS || advisory.CVSS != 7.2 {
		t.Errorf("CVSS = %v (has=%v), want 7.2", advisory.CVSS, advisory.HasCVSS)
	}
}

func TestCPEVendorProduct(t *testing.T) {
	cases := []struct {
		criteria    string
		wantVendor  string
		wantProduct string
	}{
		{"cpe:2.3:a:doramart:doracms:*:*:*:*:*:*:*:*", "doramart", "doracms"},
		{"cpe:2.3:o:fortinet:fortios:7.2.0:*:*:*:*:*:*:*", "fortinet", "fortios"},
		{"cpe:2.3:h:symantec:symantec_endpoint_pro:14.3:*:*:*:*:*:*:*", "symantec", "symantec_endpoint_pro"},
		{"cpe:2.3:a:nginx:nginx", "nginx", "nginx"},
		{"cpe:2.3:a:nginx", "", ""},
		{"not-a-cpe", "", ""},
		{"", "", ""},
	}
	for _, tc := range cases {
		vendor, product := cpeVendorProduct(tc.criteria)
		if vendor != tc.wantVendor || product != tc.wantProduct {
			t.Errorf("cpeVendorProduct(%q) = %q,%q; want %q,%q", tc.criteria, vendor, product, tc.wantVendor, tc.wantProduct)
		}
	}
}

func TestCVEListPath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"cves/2026/162xxx/CVE-2026-162558.json", true},
		{"cves/2022/51xxx/CVE-2022-51038.json", true},
		{"cves/2026/162xxx/notes.txt", false},
		{"README.md", false},
		{"cves/2026/162xxx/sub/CVE-2026-1.json", false},
		{"../secrets/CVE-2026-1.json", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := CVEListPath(tc.path); got != tc.want {
			t.Errorf("CVEListPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestCapSummaryStaysOnARuneBoundary(t *testing.T) {
	// 2000 three-byte runes, so the cut lands mid-rune unless the boundary is
	// respected.
	long := strings.Repeat("é", 3000)
	got := capSummary(long)
	if len(got) > SummaryMaxBytes {
		t.Errorf("capped summary is %d bytes, want at most %d", len(got), SummaryMaxBytes)
	}
	// Every remaining rune must be intact: no replacement characters from a
	// truncated multi-byte sequence.
	if strings.ContainsRune(got, 0xFFFD) {
		t.Error("capping split a multi-byte rune")
	}
}

func TestParseTimestamp(t *testing.T) {
	if !parseTimestamp("2026-12-30T15:05:25.145Z").Equal(time.Date(2026, 12, 30, 15, 5, 25, 145000000, time.UTC)) {
		t.Error("RFC3339 with milliseconds should parse")
	}
	if got := parseTimestamp("2026-12-30"); got.Year() != 2026 || got.Day() != 30 {
		t.Errorf("date-only = %v, want 2026-12-30", got)
	}
	if !parseTimestamp("").IsZero() {
		t.Error("empty should be the zero time")
	}
	if !parseTimestamp("not a date").IsZero() {
		t.Error("unparseable should be the zero time, not an error")
	}
}
