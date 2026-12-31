package vulnfeed

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// TestLiveFeeds runs against the real feeds. It is opt-in because it needs
// network: ARTEX_LIVE_FEEDS=1 go test ./vulnfeed/ -run TestLiveFeeds -v
func TestLiveFeeds(t *testing.T) {
	if os.Getenv("ARTEX_LIVE_FEEDS") == "" {
		t.Skip("set ARTEX_LIVE_FEEDS=1 to run against the live feeds")
	}
	client := NewClient()
	client.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	t.Run("KEV", func(t *testing.T) {
		result, err := client.FetchKEV(ctx)
		if err != nil {
			t.Fatalf("FetchKEV: %v", err)
		}
		if len(result.Advisories) < 1000 {
			t.Fatalf("only %d KEV advisories parsed", len(result.Advisories))
		}
		var withProduct int
		for _, advisory := range result.Advisories {
			if advisory.Product != "" {
				withProduct++
			}
		}
		t.Logf("KEV catalogue %s: %d advisories, %d with a product name",
			result.CatalogVersion, len(result.Advisories), withProduct)
	})

	t.Run("cvelistV5", func(t *testing.T) {
		commits, err := client.RecentCVEListCommits(ctx, 3, "")
		if err != nil {
			t.Fatalf("RecentCVEListCommits: %v", err)
		}
		if len(commits) == 0 {
			t.Fatal("no recent cvelistV5 commits")
		}
		var parsed int
		for _, commit := range commits {
			for _, repoPath := range commit.Records {
				if !CVEListPath(repoPath) {
					continue
				}
				advisory, ok, err := client.FetchCVEListRecord(ctx, commit.SHA, repoPath)
				if err != nil {
					t.Errorf("FetchCVEListRecord %s: %v", repoPath, err)
					continue
				}
				if ok {
					parsed++
					t.Logf("  %s vendor=%q product=%q cvss=%v published=%s",
						advisory.CVEID, advisory.Vendor, advisory.Product, advisory.CVSS,
						advisory.Published.Format("2006-01-02"))
				}
			}
		}
		if parsed == 0 {
			t.Fatal("no CVE records parsed from recent commits")
		}
	})

	t.Run("NVD by CPE", func(t *testing.T) {
		advisories, err := client.SearchNVDByCPE(ctx, "cpe:2.3:o:fortinet:fortios:7.2.0:*:*:*:*:*:*:*")
		if err != nil {
			t.Fatalf("SearchNVDByCPE: %v", err)
		}
		if len(advisories) == 0 {
			t.Fatal("NVD returned nothing for a FortiOS CPE")
		}
		t.Logf("NVD CPE query returned %d advisories; first %s vendor=%q product=%q cvss=%v",
			len(advisories), advisories[0].CVEID, advisories[0].Vendor, advisories[0].Product, advisories[0].CVSS)
	})

	t.Run("OSV", func(t *testing.T) {
		advisories, err := client.QueryOSV(ctx, "npm", "lodash", "4.17.20")
		if err != nil {
			t.Fatalf("QueryOSV: %v", err)
		}
		if len(advisories) == 0 {
			t.Fatal("OSV returned nothing for lodash 4.17.20")
		}
		t.Logf("OSV returned %d advisories; first %s summary=%q",
			len(advisories), advisories[0].CVEID, advisories[0].Summary)
	})
}
