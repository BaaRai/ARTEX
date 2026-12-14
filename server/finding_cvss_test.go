package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestPatchFindingCVSS(t *testing.T) {
	_, f, req := trafficEvidenceServer(t)
	base := fmt.Sprintf("/api/exploration/findings/%d/cvss", f.FindingID)

	var out struct {
		ID            string  `json:"id"`
		CvssVector    string  `json:"cvss_vector"`
		CvssScore     float64 `json:"cvss_score"`
		CvssConfirmed bool    `json:"cvss_confirmed"`
	}

	// 200: valid vector is scored, recorded, returned canonical (CVSS:3.1-labelled).
	w := req("PATCH", base, `{"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","confirmed":true}`)
	if w.Code != 200 {
		t.Fatalf("patch: %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	const wantID = "%d"
	if out.ID != fmt.Sprintf(wantID, f.FindingID) || out.CvssVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" || out.CvssScore != 7.5 || !out.CvssConfirmed {
		t.Fatalf("response = %+v", out)
	}

	// Detail endpoint reflects the stored values.
	dw := req("GET", fmt.Sprintf("/api/exploration/findings/%d", f.FindingID), "")
	if dw.Code != 200 {
		t.Fatalf("get: %d %s", dw.Code, dw.Body)
	}
	var detail struct {
		CvssVector    string   `json:"cvss_vector"`
		CvssScore     *float64 `json:"cvss_score"`
		CvssConfirmed bool     `json:"cvss_confirmed"`
	}
	if err := json.Unmarshal(dw.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.CvssVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" || detail.CvssScore == nil || *detail.CvssScore != 7.5 || !detail.CvssConfirmed {
		t.Fatalf("detail = %+v", detail)
	}

	// 400: invalid value names the metric, unknown metric names the code too.
	w = req("PATCH", base, `{"vector":"AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","confirmed":false}`)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "AV") {
		t.Fatalf("bad value: %d %s", w.Code, w.Body)
	}
	w = req("PATCH", base, `{"vector":"AV:N/BZ:Q","confirmed":false}`)
	if w.Code != 400 {
		t.Fatalf("unknown metric: %d %s", w.Code, w.Body)
	}
	// 400: empty vector / empty body.
	w = req("PATCH", base, `{"vector":"  ","confirmed":false}`)
	if w.Code != 400 {
		t.Fatalf("empty vector: %d %s", w.Code, w.Body)
	}
	w = req("PATCH", base, `{}`)
	if w.Code != 400 {
		t.Fatalf("empty body: %d %s", w.Code, w.Body)
	}

	// 404: unknown numeric finding id.
	w = req("PATCH", "/api/exploration/findings/999999999/cvss", `{"vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","confirmed":true}`)
	if w.Code != 404 {
		t.Fatalf("missing id: %d %s", w.Code, w.Body)
	}
	// 400: non-numeric id.
	w = req("PATCH", "/api/exploration/findings/abc/cvss", `{"vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","confirmed":true}`)
	if w.Code != 400 {
		t.Fatalf("non-numeric id: %d %s", w.Code, w.Body)
	}

	// A rejected vector must not disturb previously stored values.
	dw = req("GET", fmt.Sprintf("/api/exploration/findings/%d", f.FindingID), "")
	if dw.Code != 200 {
		t.Fatalf("get after 400s: %d %s", dw.Code, dw.Body)
	}
	if err := json.Unmarshal(dw.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.CvssVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" || detail.CvssScore == nil || *detail.CvssScore != 7.5 || !detail.CvssConfirmed {
		t.Fatalf("row disturbed by rejected vectors: %+v", detail)
	}
}

// An environmental-bearing vector must surface the environmental score next to
// the base one (PATCH response and finding detail), while a base-only vector
// keeps publishing a single number.
func TestPatchFindingCVSSEnvironmental(t *testing.T) {
	_, f, req := trafficEvidenceServer(t)
	base := fmt.Sprintf("/api/exploration/findings/%d/cvss", f.FindingID)

	var out struct {
		CvssVector   string   `json:"cvss_vector"`
		CvssScore    float64  `json:"cvss_score"`
		CvssEnvScore *float64 `json:"cvss_env_score"`
	}

	// Base-only vector: no environmental number is published (it would equal base).
	w := req("PATCH", base, `{"vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","confirmed":false}`)
	if w.Code != 200 {
		t.Fatalf("patch base-only: %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.CvssScore != 7.5 || out.CvssEnvScore != nil {
		t.Fatalf("base-only patch = %+v, want cvss_score 7.5 and no cvss_env_score", out)
	}

	// Temporal codes lower it: E:F/RL:O/RC:C on that base is 7.0.
	w = req("PATCH", base, `{"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:F/RL:O/RC:C","confirmed":true}`)
	if w.Code != 200 {
		t.Fatalf("patch temporal: %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.CvssScore != 7.5 || out.CvssEnvScore == nil || *out.CvssEnvScore != 7.0 {
		t.Fatalf("temporal patch = %+v, want cvss_score 7.5 + cvss_env_score 7.0", out)
	}

	// The detail endpoint derives the same number from the stored vector.
	dw := req("GET", fmt.Sprintf("/api/exploration/findings/%d", f.FindingID), "")
	if dw.Code != 200 {
		t.Fatalf("get: %d %s", dw.Code, dw.Body)
	}
	var detail struct {
		CvssVector   string   `json:"cvss_vector"`
		CvssScore    *float64 `json:"cvss_score"`
		CvssEnvScore *float64 `json:"cvss_env_score"`
	}
	if err := json.Unmarshal(dw.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.CvssVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:F/RL:O/RC:C" ||
		detail.CvssScore == nil || *detail.CvssScore != 7.5 ||
		detail.CvssEnvScore == nil || *detail.CvssEnvScore != 7.0 {
		t.Fatalf("detail = %+v", detail)
	}

	// A hand-corrupted stored vector must not break the read path: the derived
	// field simply stays absent.
	if got := envScoreFor("AV:N/AC:L/PR:N/UI:N/S:U/C:Q/I:N/A:N"); got != nil {
		t.Errorf("envScoreFor(invalid) = %v, want nil", *got)
	}
}

// A finding deleted between the score UPDATE and the read-back must answer
// 404 instead of dereferencing a nil finding. The trigger deletes the row
// right after the UPDATE touches it, which is exactly that race.
func TestPatchFindingCVSSVanishedFinding(t *testing.T) {
	s, _, req := trafficEvidenceServer(t)
	id, err := s.m.pg.AddFinding(0, 0, "sqli", "vanishing finding", "high", "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("artex_test_cvss_vanish_%d", id)
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS ` + name + ` ON findings`)
		_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS ` + name + `()`)
		_, _ = s.m.pg.Exec(`DELETE FROM findings WHERE id=$1`, id)
	})
	if _, err := s.m.pg.Exec(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN DELETE FROM findings WHERE id = NEW.id; RETURN NULL; END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(fmt.Sprintf(`CREATE TRIGGER %s AFTER UPDATE ON findings FOR EACH ROW WHEN (NEW.id = %d) EXECUTE FUNCTION %s()`, name, id, name)); err != nil {
		t.Fatal(err)
	}
	w := req("PATCH", fmt.Sprintf("/api/exploration/findings/%d/cvss", id), `{"vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","confirmed":true}`)
	if w.Code != 404 {
		t.Fatalf("vanished finding: %d %s", w.Code, w.Body)
	}
}
