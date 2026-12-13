package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type gcTestResponse struct {
	Removed  int64 `json:"removed"`
	DryRun   bool  `json:"dry_run"`
	Evidence struct {
		Removed                     int64 `json:"removed"`
		SnapshotsDeleted            int64 `json:"snapshots_deleted"`
		SnapshotsMarkedUnreferenced int64 `json:"snapshots_marked_unreferenced"`
		BlobsRemoved                int64 `json:"blobs_removed"`
	} `json:"evidence"`
	Archive struct {
		Removed int64 `json:"removed"`
	} `json:"archive"`
	Traffic struct {
		Removed int64 `json:"removed"`
		Days    int   `json:"days"`
	} `json:"traffic"`
	Errors []string `json:"errors"`
	Error  string   `json:"error"`
}

func decodeGCResponse(t *testing.T, w *httptest.ResponseRecorder) gcTestResponse {
	t.Helper()
	// The pre-stub contract was at least {"removed": <total>}; assert the
	// key is present at the top level, not just decodable as zero.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("gc response is not JSON: %v (%s)", err, w.Body.String())
	}
	if _, ok := raw["removed"]; !ok {
		t.Fatalf("gc response missing top-level \"removed\" key: %s", w.Body.String())
	}
	var resp gcTestResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode gc response: %v (%s)", err, w.Body.String())
	}
	return resp
}

// (a) Backwards compatibility: an empty-body POST (and the legacy
// frontend's `?ttl=...` + `{}` call) returns 200 with a removed count,
// exactly like the old stub, plus component detail.
func TestGCHandlerEmptyBodyCompat(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)
	for _, tc := range []struct{ path, body string }{
		{"/api/gc", ""},
		{"/api/gc", "{}"},
		{"/api/gc?ttl=86400", "{}"},
	} {
		w := request("POST", tc.path, tc.body)
		if w.Code != http.StatusOK {
			t.Fatalf("POST %s body %q: HTTP %d %s, want 200", tc.path, tc.body, w.Code, w.Body.String())
		}
		resp := decodeGCResponse(t, w)
		if resp.DryRun {
			t.Fatalf("POST %s: dry_run = true, want false", tc.path)
		}
		if resp.Removed != resp.Evidence.Removed+resp.Archive.Removed+resp.Traffic.Removed {
			t.Fatalf("POST %s: removed=%d but components sum to %d+%d+%d",
				tc.path, resp.Removed, resp.Evidence.Removed, resp.Archive.Removed, resp.Traffic.Removed)
		}
		if len(resp.Errors) != 0 {
			t.Fatalf("POST %s: unexpected errors %v", tc.path, resp.Errors)
		}
	}
}

// (b) dry_run must not delete anything: the underlying mechanisms have no
// count-only mode, so the handler short-circuits the collectors. The
// follow-up real run then proves the same expired exchange really was
// collectable — and that traffic removal is gated on the operator-set
// retention window, not on any gc-supplied TTL.
func TestGCHandlerDryRunDoesNotDelete(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	t.Cleanup(func() { pg.Exec(`DELETE FROM settings WHERE key='traffic_retention_days'`) })

	if w := request("PUT", "/api/settings", `{"traffic_retention_days":30}`); w.Code != http.StatusOK {
		t.Fatalf("PUT traffic_retention_days=30: HTTP %d %s", w.Code, w.Body.String())
	}
	// ts=1, far outside the 30-day window.
	seedServerEvidenceFlow(t, s, "gc-dryrun-old", []byte("old"))
	countExchange := func(id string) int {
		t.Helper()
		var n int
		if err := s.m.traffic.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id=?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := countExchange("gc-dryrun-old"); n != 1 {
		t.Fatalf("seeded exchange count = %d, want 1", n)
	}

	w := request("POST", "/api/gc", `{"dry_run":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/gc dry_run: HTTP %d %s", w.Code, w.Body.String())
	}
	resp := decodeGCResponse(t, w)
	if !resp.DryRun {
		t.Fatal("dry_run response: dry_run = false, want true")
	}
	if resp.Removed != 0 || resp.Traffic.Removed != 0 || resp.Traffic.Days != 30 {
		t.Fatalf("dry_run response removed=%d traffic=%+v, want removed=0 traffic.removed=0 days=30", resp.Removed, resp.Traffic)
	}
	if n := countExchange("gc-dryrun-old"); n != 1 {
		t.Fatalf("dry_run deleted the expired exchange (count=%d), want 1", n)
	}

	// The real run removes exactly that expired exchange.
	w = request("POST", "/api/gc", "")
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/gc: HTTP %d %s", w.Code, w.Body.String())
	}
	resp = decodeGCResponse(t, w)
	if resp.Traffic.Removed != 1 || resp.Removed < 1 {
		t.Fatalf("real gc: traffic.removed=%d removed=%d, want traffic=1 and removed>=1", resp.Traffic.Removed, resp.Removed)
	}
	if n := countExchange("gc-dryrun-old"); n != 0 {
		t.Fatalf("real gc left the expired exchange (count=%d), want 0", n)
	}
}

// Evidence safety end-to-end: a live bound snapshot survives a gc run;
// once its finding is deleted and the snapshot/blob ages past the 24h
// grace, the counted collector reports and performs the removal.
func TestGCHandlerEvidenceKeepsLiveAndCollectsAged(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	ctx := context.Background()
	body := []byte("unique gc evidence body")
	seedServerEvidenceFlow(t, s, "gc-evidence", body)

	store := s.evidenceStore()
	bound, err := store.Bind(ctx, f.FindingID, []db.TrafficRef{{TrafficID: "gc-evidence"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(bound.Bindings) != 1 {
		t.Fatalf("bindings = %d, want 1", len(bound.Bindings))
	}
	snap := bound.Bindings[0].Snapshot

	// Phase 1: the snapshot is bound to a live finding — gc must not
	// delete the row or the body.
	w := request("POST", "/api/gc", "")
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/gc (live): HTTP %d %s", w.Code, w.Body.String())
	}
	resp := decodeGCResponse(t, w)
	if resp.Evidence.SnapshotsDeleted != 0 {
		t.Fatalf("gc deleted %d live-bound snapshots, want 0", resp.Evidence.SnapshotsDeleted)
	}
	file, _, err := store.OpenBody(snap, "response")
	if err != nil {
		t.Fatalf("bound evidence body unreadable after gc: %v", err)
	}
	got, err := io.ReadAll(file)
	file.Close()
	if err != nil || string(got) != string(body) {
		t.Fatalf("bound evidence body = %q (err %v), want %q", got, err, body)
	}

	// Phase 2: delete the finding (dropping the binding), then age the
	// snapshot row and both blob files past the 24h grace so a single
	// manual gc pass can collect them.
	if _, err := s.m.PG().DeleteFinding(f.FindingID); err != nil {
		t.Fatal(err)
	}
	aged := time.Now().Add(-25 * time.Hour)
	if _, err := s.m.PG().Exec(`UPDATE traffic_evidence_snapshots SET unreferenced_at=$1 WHERE id=$2`, aged, snap.ID); err != nil {
		t.Fatal(err)
	}
	evDir := filepath.Join(s.m.dir, "evidence")
	respBlob := filepath.Join(evDir, "blobs", snap.RespHash[:2], snap.RespHash+".bin")
	for _, h := range []string{snap.RespHash, snap.ReqHash} {
		p := filepath.Join(evDir, "blobs", h[:2], h+".bin")
		if err := os.Chtimes(p, aged, aged); err != nil {
			t.Fatalf("age blob %s: %v", p, err)
		}
	}

	w = request("POST", "/api/gc", "")
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/gc (aged): HTTP %d %s", w.Code, w.Body.String())
	}
	resp = decodeGCResponse(t, w)
	if resp.Evidence.SnapshotsDeleted != 1 {
		t.Fatalf("gc snapshots_deleted = %d, want 1 (resp %+v)", resp.Evidence.SnapshotsDeleted, resp.Evidence)
	}
	if resp.Evidence.BlobsRemoved < 1 {
		t.Fatalf("gc blobs_removed = %d, want >=1", resp.Evidence.BlobsRemoved)
	}
	if _, err := os.Stat(respBlob); !os.IsNotExist(err) {
		t.Fatalf("aged response blob still present (stat err %v), want collected", err)
	}
}

// (c) Pure aggregation: partial failure keeps going and counts what
// succeeded; dry-run invokes nothing. The handler's all-failed → 500 /
// partial → 200 policy is built on allFailed(), asserted here.
func TestGCExecuteCollectors(t *testing.T) {
	boom := errors.New("boom")
	ran := map[string]int{}
	mk := func(name string, n int64, err error) gcCollector {
		return gcCollector{name: name, run: func(context.Context) (int64, bool, error) {
			ran[name]++
			return n, true, err
		}}
	}
	ctx := context.Background()

	report := executeGC(ctx, false, []gcCollector{
		mk("evidence", 3, nil),
		mk("traffic", 0, boom),
		mk("archive", 2, nil),
	})
	if report.removed != 5 || report.removedFor("evidence") != 3 || report.removedFor("traffic") != 0 || report.removedFor("archive") != 2 {
		t.Fatalf("partial report removed=%d outcomes=%+v, want total 5 (3/0/2)", report.removed, report.outcomes)
	}
	if len(report.errs) != 1 || !strings.Contains(report.errs[0], "traffic") || !strings.Contains(report.errs[0], "boom") {
		t.Fatalf("partial report errs = %v, want one traffic/boom entry", report.errs)
	}
	if report.allFailed() {
		t.Fatal("partial failure reported as allFailed, want false (handler returns 200)")
	}

	report = executeGC(ctx, false, []gcCollector{mk("evidence", 0, boom), mk("traffic", 0, boom)})
	if !report.allFailed() || report.removed != 0 || len(report.errs) != 2 {
		t.Fatalf("all-fail report %+v errs=%v, want allFailed=true removed=0 errs=2", report, report.errs)
	}

	// A count returned alongside an error still counts (work committed
	// before a later step failed), and negatives clamp to 0.
	report = executeGC(ctx, false, []gcCollector{mk("traffic", 4, boom), mk("evidence", -3, nil)})
	if report.removed != 4 || report.removedFor("evidence") != 0 {
		t.Fatalf("clamp report removed=%d outcomes=%+v, want 4 total, evidence 0", report.removed, report.outcomes)
	}

	ran = map[string]int{}
	report = executeGC(ctx, true, []gcCollector{mk("evidence", 9, nil)})
	if len(ran) != 0 || report.removed != 0 || report.attempted != 0 || report.allFailed() {
		t.Fatalf("dry_run ran collectors %v report %+v, want no runs and attempted=0", ran, report)
	}

	report = executeGC(ctx, false, nil)
	if report.removed != 0 || report.allFailed() || len(report.errs) != 0 {
		t.Fatalf("no-collector report %+v, want graceful zeros", report)
	}
}

// (a/c) Handler-level grace: a server with no manager/stores still answers
// the stub-compatible 200 {"removed":0,...}, and malformed JSON is a 400
// in the codebase's writeErr shape. No DB needed — gc is invoked directly.
func TestGCHandlerNilStoresAndBadBody(t *testing.T) {
	for _, srv := range []*Server{{}, {m: &Manager{}}} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/gc", strings.NewReader(""))
		srv.gc(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("nil-store gc: HTTP %d %s, want 200", w.Code, w.Body.String())
		}
		resp := decodeGCResponse(t, w)
		if resp.Removed != 0 || resp.Evidence.Removed != 0 || resp.Archive.Removed != 0 || resp.Traffic.Removed != 0 {
			t.Fatalf("nil-store gc resp %+v, want all zeros", resp)
		}
	}

	srv := &Server{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/gc", strings.NewReader("{not json"))
	srv.gc(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("malformed gc body: HTTP %d %s, want 400", w.Code, w.Body.String())
	}
	var errResp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil || errResp.Error == "" {
		t.Fatalf("malformed gc body response %q (err %v), want {\"error\":...}", w.Body.String(), err)
	}
}
