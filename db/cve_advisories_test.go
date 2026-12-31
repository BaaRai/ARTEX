package db

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/vulnfeed"
)

// These need PostgreSQL (ARTEX_PG_DSN); they skip without it. Open applies
// schema.sql and the versioned migrations, so this also proves that
// 0051_cve_advisories.sql applies cleanly and that the store's SQL is valid
// against the real schema.

const (
	testAdvisoryCVE   = "CVE-2026-999001"
	testAdvisoryKEVCV = "CVE-2026-999002"
	testFingerprintIP = "203.0.113.77" // TEST-NET-3, never routed
)

func openAdvisoryTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM cve_asset_candidates WHERE cve_id IN ($1,$2)`, testAdvisoryCVE, testAdvisoryKEVCV)
		_, _ = d.Exec(`DELETE FROM cve_advisories WHERE cve_id IN ($1,$2)`, testAdvisoryCVE, testAdvisoryKEVCV)
		_, _ = d.Exec(`DELETE FROM vulnfeed_cursor WHERE feed IN ('kev:last_run','cvelist:last_run','cvelist:sha')`)
		_, _ = d.Exec(`DELETE FROM assets WHERE ip = $1`, testFingerprintIP)
		d.Close()
	})
	return d
}

func TestCVEAdvisoryUpsertAndPresenceSync(t *testing.T) {
	d := openAdvisoryTestDB(t)
	ctx := context.Background()
	store := d.CVEAdvisories()
	published := time.Date(2026, 12, 30, 15, 5, 25, 0, time.UTC)
	score := 9.6

	_, err := store.UpsertAdvisories(ctx, []vulnfeed.Advisory{
		{
			CVEID: testAdvisoryCVE, Source: vulnfeed.SourceCVEList,
			Published: published, Vendor: "doramart", Product: "DoraCMS",
			Summary: "DoraCMS Message users.js cross site scripting",
			CWEs:    []string{"CWE-79"},
			CPEs:    []string{"cpe:2.3:a:doramart:doracms:*:*:*:*:*:*:*:*"},
			CVSS:    score, HasCVSS: true,
		},
		{
			CVEID: testAdvisoryKEVCV, Source: vulnfeed.SourceKEV,
			Vendor: "Trellix", Product: "Trellix HX Console",
			InKEV: true, KEVDateAdded: "2026-12-30",
			KEVRequiredAction: "Apply mitigations", KEVRansomware: true,
		},
	})
	if err != nil {
		t.Fatalf("UpsertAdvisories: %v", err)
	}

	var count int
	if err := d.QueryRowContext(ctx,
		`SELECT count(*) FROM cve_advisories WHERE cve_id IN ($1,$2)`,
		testAdvisoryCVE, testAdvisoryKEVCV).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("stored %d rows, want 2", count)
	}

	// Re-upserting the cvelist row without a vendor must not blank the stored
	// one, and must not create a second row.
	_, err = store.UpsertAdvisories(ctx, []vulnfeed.Advisory{
		{CVEID: testAdvisoryCVE, Source: vulnfeed.SourceCVEList, Summary: "revised summary"},
	})
	if err != nil {
		t.Fatalf("second UpsertAdvisories: %v", err)
	}
	var (
		vendor, product, summary string
		rows                     int
	)
	if err := d.QueryRowContext(ctx,
		`SELECT vendor, product, summary, (SELECT count(*) FROM cve_advisories WHERE cve_id=$1)
		 FROM cve_advisories WHERE cve_id=$1`, testAdvisoryCVE).
		Scan(&vendor, &product, &summary, &rows); err != nil {
		t.Fatal(err)
	}
	if vendor != "doramart" || product != "DoraCMS" {
		t.Errorf("vendor/product = %q/%q, want the stored values preserved", vendor, product)
	}
	if summary != "revised summary" {
		t.Errorf("summary = %q, want the revised value", summary)
	}
	if rows != 1 {
		t.Errorf("got %d rows for one (cve_id, source), want 1", rows)
	}

	// A KEV row the fresh catalogue no longer lists stops being flagged.
	if _, err := store.SyncKEVPresence(ctx, []string{testAdvisoryCVE}); err != nil {
		t.Fatalf("SyncKEVPresence: %v", err)
	}
	var inKEV bool
	if err := d.QueryRowContext(ctx,
		`SELECT in_kev FROM cve_advisories WHERE cve_id=$1 AND source='kev'`,
		testAdvisoryKEVCV).Scan(&inKEV); err != nil {
		t.Fatal(err)
	}
	if inKEV {
		t.Error("a KEV row absent from the catalogue should have in_kev cleared")
	}
}

func TestFingerprintWideningAndCandidateMatch(t *testing.T) {
	d := openAdvisoryTestDB(t)
	ctx := context.Background()
	store := d.CVEAdvisories()
	assets := d.Assets()

	assetID, err := assets.UpsertIP(UpsertIPReq{
		IP: testFingerprintIP,
		OpenPorts: []PortService{{
			Port:    443,
			Service: "https",
			Product: "nginx",
			Version: "1.20.1",
			CPE:     "cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*",
		}},
	})
	if err != nil {
		t.Fatalf("UpsertIP: %v", err)
	}

	// The widened fields must survive the round trip through the jsonb array.
	got, err := assets.GetByIDs([]int64{assetID})
	if err != nil {
		t.Fatalf("GetByIDs: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d assets, want 1", len(got))
	}
	if len(got[0].OpenPorts) != 1 {
		t.Fatalf("open_ports = %v, want one entry", got[0].OpenPorts)
	}
	port := got[0].OpenPorts[0]
	for key, want := range map[string]string{
		"product": "nginx",
		"version": "1.20.1",
		"cpe":     "cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*",
	} {
		if actual, _ := port[key].(string); actual != want {
			t.Errorf("open_ports[0][%q] = %v, want %q", key, port[key], want)
		}
	}

	// The watcher's scan must see it.
	fingerprints, err := store.ListFingerprintAssets(ctx, 500)
	if err != nil {
		t.Fatalf("ListFingerprintAssets: %v", err)
	}
	found := false
	for _, fingerprint := range fingerprints {
		if fingerprint.ID == assetID {
			found = true
			if len(fingerprint.OpenPorts) != 1 {
				t.Errorf("asset %d has %d open ports, want 1", assetID, len(fingerprint.OpenPorts))
			}
		}
	}
	if !found {
		t.Error("the asset with a versioned open port should be returned by ListFingerprintAssets")
	}

	// A stored advisory is matched to the asset by product name.
	if _, err := store.UpsertAdvisories(ctx, []vulnfeed.Advisory{
		{CVEID: testAdvisoryCVE, Source: vulnfeed.SourceNVD, Vendor: "nginx", Product: "nginx"},
	}); err != nil {
		t.Fatalf("UpsertAdvisories: %v", err)
	}
	advisories, err := store.ListAdvisoriesForProducts(ctx, []string{"nginx", "NGINX"}, 100)
	if err != nil {
		t.Fatalf("ListAdvisoriesForProducts: %v", err)
	}
	var matched bool
	for _, advisory := range advisories {
		if advisory.CVEID == testAdvisoryCVE {
			matched = true
		}
	}
	if !matched {
		t.Error("the nginx advisory should match the nginx product name")
	}

	if _, err := store.UpsertCandidates(ctx, []CVECandidate{{
		AssetID: assetID, CVEID: testAdvisoryCVE,
		Source: "nvd", MatchKind: "cpe", MatchedOn: "cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*",
	}}); err != nil {
		t.Fatalf("UpsertCandidates: %v", err)
	}
	// Upserting the same candidate again must not duplicate it.
	if _, err := store.UpsertCandidates(ctx, []CVECandidate{{
		AssetID: assetID, CVEID: testAdvisoryCVE,
		Source: "nvd", MatchKind: "cpe", MatchedOn: "cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*",
	}}); err != nil {
		t.Fatalf("repeat UpsertCandidates: %v", err)
	}
	var candidates int
	if err := d.QueryRowContext(ctx,
		`SELECT count(*) FROM cve_asset_candidates WHERE asset_id=$1 AND cve_id=$2`,
		assetID, testAdvisoryCVE).Scan(&candidates); err != nil {
		t.Fatal(err)
	}
	if candidates != 1 {
		t.Errorf("got %d candidate rows, want 1", candidates)
	}
}

func TestVulnfeedCursorRoundTrip(t *testing.T) {
	d := openAdvisoryTestDB(t)
	ctx := context.Background()
	store := d.CVEAdvisories()

	cursor, err := store.GetVulnfeedCursor(ctx, "cvelist:sha")
	if err != nil {
		t.Fatalf("GetVulnfeedCursor: %v", err)
	}
	if cursor != "" {
		t.Errorf("an unset cursor should read as empty, got %q", cursor)
	}
	if err := store.SetVulnfeedCursor(ctx, "cvelist:sha", "abc123"); err != nil {
		t.Fatalf("SetVulnfeedCursor: %v", err)
	}
	cursor, err = store.GetVulnfeedCursor(ctx, "cvelist:sha")
	if err != nil {
		t.Fatal(err)
	}
	if cursor != "abc123" {
		t.Errorf("cursor = %q, want abc123", cursor)
	}
	if err := store.SetVulnfeedCursor(ctx, "cvelist:sha", "def456"); err != nil {
		t.Fatal(err)
	}
	cursor, _ = store.GetVulnfeedCursor(ctx, "cvelist:sha")
	if cursor != "def456" {
		t.Errorf("cursor = %q, want the updated def456", cursor)
	}
}
