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

// A finding deleted between the CVSS write and the read-back answers 404, not
// a nil dereference. The test trigger deletes the row right after the update.
func TestPatchFindingCVSSFindingVanishes(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	fn := fmt.Sprintf("test_cvss_vanish_%d", f.FindingID)
	drop := func() {
		_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS ` + fn + ` ON findings`)
		_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
	}
	t.Cleanup(drop)
	for _, q := range []string{
		`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN DELETE FROM findings WHERE id = OLD.id; RETURN NULL; END $$`,
		fmt.Sprintf(`CREATE TRIGGER %s AFTER UPDATE ON findings FOR EACH ROW WHEN (OLD.id = %d) EXECUTE FUNCTION %s()`, fn, f.FindingID, fn),
	} {
		if _, err := s.m.pg.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { // a panicking handler fails this test, not the whole binary
		if r := recover(); r != nil {
			t.Fatalf("handler panicked: %v", r)
		}
	}()
	w := req("PATCH", fmt.Sprintf("/api/exploration/findings/%d/cvss", f.FindingID), `{"vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","confirmed":true}`)
	if w.Code != 404 {
		t.Fatalf("vanished finding: %d %s", w.Code, w.Body)
	}
}
