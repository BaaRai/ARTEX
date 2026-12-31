package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/vulnfeed"
)

func TestCVESearchIsSeededForPlannerAndWorker(t *testing.T) {
	t.Parallel()
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key != "cve_search" {
			continue
		}
		if len(seed.Agents) != 2 || seed.Agents[0] != "planner" || seed.Agents[1] != "worker" {
			t.Fatalf("cve_search bindings = %#v, want planner and worker", seed.Agents)
		}
		// The whole point of the tool is that a hit is not proof, so the
		// description has to say it rather than leave the worker to assume.
		for _, want := range []string{"hypothesis", "negative control"} {
			if !strings.Contains(seed.Desc, want) {
				t.Errorf("cve_search description missing %q: %q", want, seed.Desc)
			}
		}
		return
	}
	t.Fatal("cve_search is missing from the built-in tool catalog")
}

func TestCVESearchRunQueriesNVDByProductAndVersion(t *testing.T) {
	t.Parallel()
	response := `{
      "totalResults": 1,
      "vulnerabilities": [
        {"cve": {
          "id": "cve-2024-21762",
          "published": "2024-02-09T18:15:00.000",
          "descriptions": [{"lang":"en","value":"Out-of-bounds write in Fortinet FortiSSLVPN"}],
          "metrics": {"cvssMetricV31":[{"cvssData":{"baseScore":9.6}}]}
        }}
      ]
    }`
	var gotKeyword string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKeyword = r.URL.Query().Get("keywordSearch")
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)

	client := newCVELookupClient(srv.Client(), cveLookupBaseURL, cveLookupMaxResponseBytes, cveLookupCacheTTL)
	client.nvdSearchURL = srv.URL

	res, err := cveSearchRun(t.Context(), json.RawMessage(`{"product":"fortios","version":"7.2"}`), client, "", "")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	if gotKeyword != "fortios 7.2" {
		t.Errorf("keywordSearch = %q, want %q", gotKeyword, "fortios 7.2")
	}
	out := res.Flatten()
	for _, want := range []string{"CVE-2024-21762", "9.6", "fortios"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q: %s", want, out)
		}
	}
}

func TestCVESearchRunProductOnlyAndErrors(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"totalResults":0,"vulnerabilities":[]}`)
	}))
	t.Cleanup(srv.Close)
	client := newCVELookupClient(srv.Client(), cveLookupBaseURL, cveLookupMaxResponseBytes, cveLookupCacheTTL)
	client.nvdSearchURL = srv.URL

	// A product with no version is a valid query, not an error.
	if res, err := cveSearchRun(t.Context(), json.RawMessage(`{"product":"lodash"}`), client, "", ""); err != nil || res.IsError {
		t.Fatalf("product-only run = %v, %v", res, err)
	}

	for _, tc := range []struct{ name, in, want string }{
		{"blank product", `{"product":"  "}`, "product is required"},
		{"invalid json", `{`, "JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := cveSearchRun(t.Context(), json.RawMessage(tc.in), client, "", "")
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), tc.want) {
				t.Fatalf("result = %q (isError=%v), want an error containing %q", res.Flatten(), res.IsError, tc.want)
			}
		})
	}
}

func TestCVESearchResultSaysWhenTheListWasCut(t *testing.T) {
	t.Parallel()
	advisories := make([]vulnfeed.Advisory, 0, 25)
	for i := range 25 {
		advisories = append(advisories, vulnfeed.Advisory{
			CVEID:  "CVE-2026-0000" + strconv.Itoa(i),
			Source: vulnfeed.SourceNVD,
		})
	}
	out := cveSearchResult(newDataEnvelope(), "x", "", advisories).Flatten()
	if !strings.Contains(out, `"truncated":true`) || !strings.Contains(out, `"total":25`) {
		t.Errorf("a 25-item result did not report truncation: %s", out)
	}
	if !strings.Contains(out, `"shown":20`) {
		t.Errorf("a 25-item result did not cap the list at 20: %s", out)
	}
}
