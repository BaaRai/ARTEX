package report

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

var sarifNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// fakeResolver keeps unit tests independent of the knowledge pack: known
// classes resolve, everything else misses -> ARTX rule.
func fakeResolver() ResolveCWE {
	return func(vulnclass, name string) (CWERef, bool) {
		switch vulnclass {
		case "sql_injection":
			return CWERef{ID: "CWE-89", Name: "SQL Injection", URL: "https://cwe.mitre.org/data/definitions/89.html"}, true
		case "info_disclosure":
			return CWERef{ID: "CWE-200", Name: "Information Exposure"}, true // no URL: helpUri must be omitted even for CWE hits
		}
		return CWERef{}, false
	}
}

func sarifFixtures() []*db.DBFinding {
	f98 := 9.8
	return []*db.DBFinding{
		{
			ID: 11, Severity: "critical", VulnClass: "sql_injection", Name: "SQLi on /login",
			Summary: "Classic UNION-based", CvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CvssScore: &f98,
			PoELevel: 3, VerificationStatus: "verified", ReportState: "submitted",
			TrafficBindings: []db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{URL: "https://victim.tld/login"}}},
			CreatedAt:       time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		},
		{ // no bindings -> uri "-"; no CVSS -> cvss_score key absent
			ID: 12, Severity: "medium", VulnClass: "info_disclosure", Summary: "Banner leaks version",
			CreatedAt: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
		},
		{ID: 13, Severity: "low", VulnClass: "clickjacking", Name: "Missing frame-busting", CreatedAt: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)},
		{ID: 14, Severity: "high", VulnClass: "authorization", Name: "Missing authorization on admin API", Summary: strings.Repeat("a", 5000), CreatedAt: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)},
		{ID: 15, Severity: "", VulnClass: "wibble", CreatedAt: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)},
	}
}

// wantFP mirrors the pinned fingerprint contract: sha1 hex of "artex-finding-<id>".
func wantFP(t *testing.T, id int64) string {
	t.Helper()
	sum := sha1.Sum([]byte(fmt.Sprintf("artex-finding-%d", id)))
	return hex.EncodeToString(sum[:])
}

func mustSarifTree(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal("body is not valid JSON:", err)
	}
	return v
}

func sarifResults(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	runs := mustSarifTree(t, b)["runs"].([]any)
	res := runs[0].(map[string]any)["results"].([]any)
	out := make([]map[string]any, 0, len(res))
	for _, r := range res {
		out = append(out, r.(map[string]any))
	}
	return out
}

func sarifRules(t *testing.T, b []byte) map[string]map[string]any {
	t.Helper()
	runs := mustSarifTree(t, b)["runs"].([]any)
	driver := runs[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)
	rules, _ := driver["rules"].([]any)
	idx := map[string]map[string]any{}
	for _, r := range rules {
		m := r.(map[string]any)
		idx[m["id"].(string)] = m
	}
	return idx
}

// resultFP reads the result's stable fingerprint (SARIF 2.1.0 result.fingerprints).
func resultFP(r map[string]any) string {
	fps, _ := r["fingerprints"].(map[string]any)
	fp, _ := fps["artex/v1"].(string)
	return fp
}

func findResult(t *testing.T, b []byte, id int64) map[string]any {
	t.Helper()
	want := wantFP(t, id)
	for _, r := range sarifResults(t, b) {
		if resultFP(r) == want {
			return r
		}
	}
	t.Fatalf("no result with fingerprint for finding %d", id)
	return nil
}

func TestSarifEnvelope(t *testing.T) {
	b := FindingsSARIF(sarifFixtures(), fakeResolver(), sarifNow)
	v := mustSarifTree(t, b)
	if v["$schema"] != "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json" {
		t.Fatalf("$schema = %v", v["$schema"])
	}
	if v["version"] != "2.1.0" {
		t.Fatalf("version = %v", v["version"])
	}
	runs := v["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("runs len = %d", len(runs))
	}
	run := runs[0].(map[string]any)
	if _, present := run["originalUriBaseIds"]; present {
		t.Fatal("originalUriBaseIds must be absent")
	}
	// SARIF 2.1.0 run/result objects reject unknown properties: the timestamp
	// lives on an invocation, the fingerprint in the fingerprints map.
	if _, present := run["invocationTimestamp"]; present {
		t.Fatal("run.invocationTimestamp is not a SARIF 2.1.0 property")
	}
	inv, _ := run["invocations"].([]any)
	if len(inv) != 1 || inv[0].(map[string]any)["executionSuccessful"] != true || inv[0].(map[string]any)["startTimeUtc"] != "2026-12-04T12:00:00Z" {
		t.Fatalf("invocations = %v", run["invocations"])
	}
	for _, r := range sarifResults(t, b) {
		if _, present := r["fingerprint"]; present {
			t.Fatal("result.fingerprint is not a SARIF 2.1.0 property (use fingerprints)")
		}
	}
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "ARTEx" || driver["informationUri"] != "https://drael.sh/artex" || driver["version"] != "artex-bench-v2" {
		t.Fatalf("driver = %v", driver)
	}
	if !bytes.HasSuffix(b, []byte("}\n")) {
		t.Fatal("output must end with a newline")
	}
}

func TestSarifLevelMatrix(t *testing.T) {
	b := FindingsSARIF(sarifFixtures(), fakeResolver(), sarifNow)
	want := map[int64]string{11: "error", 14: "error", 12: "warning", 13: "note", 15: "note"}
	got := map[int64]string{}
	for _, r := range sarifResults(t, b) {
		got[findingIDByFP(t, resultFP(r))] = r["level"].(string)
	}
	for id, lvl := range want {
		if got[id] != lvl {
			t.Errorf("finding %d level = %q, want %q", id, got[id], lvl)
		}
	}
}

// findingIDByFP inverts the pinned fingerprint for the fixture ids.
func findingIDByFP(t *testing.T, fp string) int64 {
	t.Helper()
	for _, id := range []int64{11, 12, 13, 14, 15} {
		if wantFP(t, id) == fp {
			return id
		}
	}
	t.Fatalf("unknown fingerprint %q", fp)
	return 0
}

func TestSarifLocationsAndRules(t *testing.T) {
	b := FindingsSARIF(sarifFixtures(), fakeResolver(), sarifNow)
	rules := sarifRules(t, b)

	uriOf := func(id int64) string {
		r := findResult(t, b, id)
		locs := r["locations"].([]any)
		if len(locs) != 1 {
			t.Fatalf("finding %d locations len = %d", id, len(locs))
		}
		return locs[0].(map[string]any)["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"].(string)
	}
	if uri := uriOf(11); uri != "https://victim.tld/login" {
		t.Fatalf("uri(11) = %q", uri)
	}
	if uri := uriOf(12); uri != "-" {
		t.Fatalf("uri(12) = %q, want \"-\"", uri)
	}

	seen := map[string]bool{}
	for _, r := range sarifResults(t, b) {
		rid := r["ruleId"].(string)
		if _, ok := rules[rid]; !ok {
			t.Fatalf("ruleId %q missing from rules[]", rid)
		}
		seen[rid] = true
	}
	if len(rules) != 5 || len(seen) != 5 {
		t.Fatalf("expected 5 unique rules, rules[]=%d seen=%d", len(rules), len(seen))
	}
	// CWE hit carries resolver-supplied name + helpUri; URL-less CWE hit omits helpUri.
	if rules["CWE-89"]["name"] != "SQL Injection" {
		t.Fatalf("CWE-89 name = %v", rules["CWE-89"]["name"])
	}
	if h, _ := rules["CWE-89"]["helpUri"].(string); h == "" {
		t.Fatal("CWE-89 should carry helpUri")
	}
	if _, present := rules["CWE-200"]["helpUri"]; present {
		t.Fatal("CWE-200 has no URL: helpUri must be omitted")
	}
	// Synthetic rule: name = slug, no helpUri.
	if rules["ARTX-clickjacking"]["name"] == "" {
		t.Fatal("ARTX rule needs a name (the slug)")
	}
	if _, present := rules["ARTX-clickjacking"]["helpUri"]; present {
		t.Fatal("ARTX rule must omit helpUri")
	}
	if p, present := rules["CWE-89"]["properties"]; present {
		if tags, ok := p.(map[string]any)["tags"]; ok && tags != nil {
			t.Fatalf("unexpected tags %v", tags)
		}
	}
}

func TestSarifCVSSProperties(t *testing.T) {
	b := FindingsSARIF(sarifFixtures(), fakeResolver(), sarifNow)
	props := findResult(t, b, 11)["properties"].(map[string]any)
	if props["cvss_vector"] != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Fatalf("cvss_vector = %v", props["cvss_vector"])
	}
	if s, ok := props["cvss_score"].(float64); !ok || s != 9.8 {
		t.Fatalf("cvss_score = %v", props["cvss_score"])
	}
	if props["poe_level"] != float64(3) || props["verification_status"] != "verified" || props["report_state"] != "submitted" {
		t.Fatalf("props = %v", props)
	}
	without := findResult(t, b, 12)
	if p, present := without["properties"]; present {
		// properties may be omitted entirely when empty; if present none of
		// the optional keys may leak through as zero values.
		m := p.(map[string]any)
		for _, k := range []string{"cvss_score", "poe_level", "verification_status", "report_state", "cvss_vector"} {
			if _, ok := m[k]; ok {
				t.Fatalf("%s must be absent when empty/nil", k)
			}
		}
	}
}

func TestSarifMessageTruncation(t *testing.T) {
	b := FindingsSARIF(sarifFixtures(), fakeResolver(), sarifNow)
	msg := findResult(t, b, 14)["message"].(map[string]any)["text"].(string)
	if len(msg) > 2000 {
		t.Fatalf("message.text bytes = %d > 2000", len(msg))
	}
	if !strings.HasPrefix(msg, "Missing authorization on admin API: ") {
		t.Fatalf("message.text prefix = %q", msg[:min(40, len(msg))])
	}
}

func TestSarifFingerprintStableAndDeterministic(t *testing.T) {
	b1 := FindingsSARIF(sarifFixtures(), fakeResolver(), sarifNow)
	b2 := FindingsSARIF(sarifFixtures(), fakeResolver(), sarifNow)
	if !bytes.Equal(b1, b2) {
		t.Fatal("two calls must produce identical bytes")
	}
	for _, id := range []int64{11, 12, 13, 14, 15} {
		if got := resultFP(findResult(t, b1, id)); got != wantFP(t, id) {
			t.Fatalf("fingerprint(%d) = %q, want %q", id, got, wantFP(t, id))
		}
	}
}
