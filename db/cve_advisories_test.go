package db

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cvss"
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

	_, fresh, err := store.UpsertAdvisories(ctx, []vulnfeed.Advisory{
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
	// Both rows are new on the first pass, which is what the watcher notifies on.
	if len(fresh) != 2 {
		t.Errorf("first pass reported %d fresh advisories (%v), want 2", len(fresh), fresh)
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
	_, secondFresh, err := store.UpsertAdvisories(ctx, []vulnfeed.Advisory{
		{CVEID: testAdvisoryCVE, Source: vulnfeed.SourceCVEList, Summary: "revised summary"},
	})
	if err != nil {
		t.Fatalf("second UpsertAdvisories: %v", err)
	}
	// Nothing is fresh on the second pass: a refresh of what is already stored
	// must not re-announce it. Asserted on this call's own result, not the first
	// pass's slice, which this statement does not overwrite.
	if len(secondFresh) != 0 {
		t.Errorf("second pass reported %d fresh advisories (%v), want 0", len(secondFresh), secondFresh)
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
	if _, _, err := store.UpsertAdvisories(ctx, []vulnfeed.Advisory{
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

// TestRecordFindingCrossChecksCVSSAgainstTheCitedCVE covers the note written
// when a worker cites a public CVE record and supplies a vector whose derived
// score disagrees with the score that record carries. The finding is never lost
// to the cross-check: the note reaches the caller, the findings row and the node
// payload, and the supplied vector stays what the finding is scored by.
func TestRecordFindingCrossChecksCVSSAgainstTheCitedCVE(t *testing.T) {
	d := openAdvisoryTestDB(t)
	ctx := t.Context()
	const advisoryScore = 9.6
	if _, _, err := d.CVEAdvisories().UpsertAdvisories(ctx, []vulnfeed.Advisory{{
		CVEID: testAdvisoryCVE, Source: vulnfeed.SourceNVD,
		Vendor: "fortinet", Product: "fortios", Summary: "FortiOS out-of-bounds write",
		CVSS: advisoryScore, HasCVSS: true,
	}}); err != nil {
		t.Fatal(err)
	}

	tk, err := d.CreateTask("cve cross-check", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)

	// Both vectors are parsed rather than assumed, so the test states which side
	// of the tolerance it is on instead of hardcoding a score that a future cvss
	// change could move.
	const agreeingVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	const disagreeingVector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
	agreeing, err := cvss.Parse(agreeingVector)
	if err != nil {
		t.Fatal(err)
	}
	disagreeing, err := cvss.Parse(disagreeingVector)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(agreeing.Score()-advisoryScore) > cvssMismatchTolerance {
		t.Fatalf("test setup: %s scores %.1f, expected within %.1f of %.1f", agreeingVector, agreeing.Score(), cvssMismatchTolerance, advisoryScore)
	}
	if math.Abs(disagreeing.Score()-advisoryScore) <= cvssMismatchTolerance {
		t.Fatalf("test setup: %s scores %.1f, expected more than %.1f from %.1f", disagreeingVector, disagreeing.Score(), cvssMismatchTolerance, advisoryScore)
	}

	record := func(tag, cveID, vector string) *RecordedFinding {
		t.Helper()
		rec, err := es.RecordFinding(ctx, RecordFindingInput{
			TaskID: tk.ID, VulnClass: "RCE", Severity: "high", Worker: "test",
			Summary: "cross-check " + tag, CVEID: cveID, CVSSVector: vector,
		})
		if err != nil {
			t.Fatalf("%s: %v", tag, err)
		}
		t.Cleanup(func() { d.DeleteFinding(rec.FindingID) })
		return rec
	}

	// 1) A vector that disagrees with the cited record is noted, and the citation
	// is stored in canonical upper-case form even though it arrived lower-case.
	dis := record("disagreeing", strings.ToLower(testAdvisoryCVE), disagreeingVector)
	if dis.CVSSMismatch == "" {
		t.Fatalf("expected a mismatch note for a vector scoring %.1f against a record scored %.1f", disagreeing.Score(), advisoryScore)
	}
	for _, want := range []string{testAdvisoryCVE, fmt.Sprintf("%.1f", advisoryScore), disagreeing.String(), fmt.Sprintf("%.1f", disagreeing.Score())} {
		if !strings.Contains(dis.CVSSMismatch, want) {
			t.Errorf("mismatch note %q does not mention %q", dis.CVSSMismatch, want)
		}
	}
	if dis.CVSSScore == nil || *dis.CVSSScore != disagreeing.Score() {
		t.Errorf("the supplied vector still scores the finding: got %v, want %.1f", dis.CVSSScore, disagreeing.Score())
	}

	// 2) A vector within tolerance of the record says nothing.
	if ok := record("agreeing", testAdvisoryCVE, agreeingVector); ok.CVSSMismatch != "" {
		t.Errorf("expected no note within tolerance, got %q", ok.CVSSMismatch)
	}

	// 3) An id that cannot be matched against cve_advisories is dropped, and a
	// dropped citation produces no note rather than a misleading one.
	dropped := record("unmatchable", "fortios 7.2", disagreeingVector)
	if dropped.CVSSMismatch != "" {
		t.Errorf("expected no note without a citable id, got %q", dropped.CVSSMismatch)
	}
	var storedCVE sql.NullString
	if err := d.QueryRow(`SELECT cve_id FROM findings WHERE id=$1`, dropped.FindingID).Scan(&storedCVE); err != nil {
		t.Fatal(err)
	}
	if storedCVE.Valid {
		t.Errorf("expected the unmatchable id to be dropped, findings.cve_id=%q", storedCVE.String)
	}

	// 4) Both columns survive the round trip through GetFinding, which scans the
	// shared column list and would otherwise shift fields into each other.
	got, err := d.GetFinding(dis.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("GetFinding returned no row")
	}
	if got.CVEID != testAdvisoryCVE {
		t.Errorf("GetFinding CVEID = %q, want %q", got.CVEID, testAdvisoryCVE)
	}
	if got.CVSSMismatch != dis.CVSSMismatch {
		t.Errorf("GetFinding CVSSMismatch = %q, want %q", got.CVSSMismatch, dis.CVSSMismatch)
	}
}
