package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
)

// stubTriage forces the advisory dedup to a chosen verdict so the duplicate
// branch runs without a live decision model (the live one was unconfigured in
// the lab, which is exactly how the duplicate findings slipped through).
type stubTriage struct {
	dupOf int64
	conf  float64
}

func (s stubTriage) Duplicate(context.Context, TriageCandidate, []TriageCandidate) (DuplicateAnswer, error) {
	return DuplicateAnswer{DuplicateOf: s.dupOf, Confidence: s.conf}, nil
}

// countTaskFindings returns how many finding nodes the task holds, so a test can
// assert that a re-verification did NOT mint a second record.
func countTaskFindings(t *testing.T, d *db.DB, explorationID int64) int {
	t.Helper()
	nodes, err := d.Exploration(explorationID).ListByKind(db.KindFinding, 500)
	if err != nil {
		t.Fatal(err)
	}
	return len(nodes)
}

func reverifyToolSet(t *testing.T, d *db.DB, task *db.Task) (*ToolSet, *traffic.Traffic) {
	t.Helper()
	tr := p43Capture(t)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID, ts.worker = d.Exploration(task.ExplorationID), task.ID, "fixture"
	ts.SetFindingRecorder(evidence.New(d, tr, filepath.Join(t.TempDir(), "evidence")))
	return ts, tr
}

// registerBaseFinding files an original finding (no traffic) and returns its
// standalone finding_id and exploration node id.
func registerBaseFinding(t *testing.T, ts *ToolSet, body string) (findingID, nodeID int64) {
	t.Helper()
	res, err := ts.addFinding().Call(context.Background(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatalf("register base finding: %v", err)
	}
	out := res.Flatten()
	if !strings.HasPrefix(out, "finding recorded: ") {
		t.Fatalf("base finding not recorded: %s", out)
	}
	var rec db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(out, "\n", 2)[1]), &rec); err != nil {
		t.Fatal(err)
	}
	return rec.FindingID, rec.NodeID
}

// A re-prova that re-confirms a known finding must attach its fresh proof to
// that finding via verifies_finding_id — never mint a duplicate (the lab bug:
// workers re-reported and stranded the traffic on new duplicate findings, while
// the originals stayed at zero bound traffic and unverified).
func TestReportFindingVerifiesExistingBindsNoDuplicate(t *testing.T) {
	prev := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(prev) })

	d := testDB(t)
	ensureTestSecrets(t, d)
	defer d.Close()
	task, err := d.CreateTask("reverify", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) }()

	ts, tr := reverifyToolSet(t, d, task)
	assetURL := "https://app.reverify.example.test/conta/criar"
	p43SeedCaptured(t, tr, "ex-reverify-1", assetURL)

	fID, nodeID := registerBaseFinding(t, ts,
		`{"vulnclass":"csrf","name":"CSRF /conta/criar","severity":"medium","summary":"account creation lacks anti-CSRF token on `+assetURL+`","evidence":"no csrf token in form"}`)

	before := countTaskFindings(t, d, task.ExplorationID)

	// Re-prova: re-worded candidate (as a fresh worker session would word it),
	// pointed at the known finding_id.
	body := `{"vulnclass":"Cross-Site Request Forgery (CWE-352)","name":"re-prova CSRF","severity":"medium","summary":"re-checked account creation CSRF","evidence":"reproduced 302","verifies_finding_id":"` +
		strconv.FormatInt(fID, 10) + `","traffic_refs":[{"traffic_id":"ex-reverify-1","role":"proof","note":"fresh proof"}]}`
	res, err := ts.addFinding().Call(context.Background(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatalf("verifies call: %v", err)
	}
	got := res.Flatten()
	if !strings.Contains(got, "re-verification bound to finding_id") || !strings.Contains(got, "bound_to_existing") {
		t.Fatalf("expected bound_to_existing, got: %s", got)
	}
	if after := countTaskFindings(t, d, task.ExplorationID); after != before {
		t.Fatalf("re-verification minted a duplicate: findings %d -> %d", before, after)
	}
	traffic, err := d.GetFindingTraffic(context.Background(), fID)
	if err != nil {
		t.Fatal(err)
	}
	if len(traffic.Bindings) != 1 {
		t.Fatalf("fresh proof did not land on the original finding: %d bindings", len(traffic.Bindings))
	}
	_ = nodeID

	// An id from outside the task is refused rather than binding onto a stranger.
	res, _ = ts.addFinding().Call(context.Background(), json.RawMessage(
		`{"vulnclass":"csrf","severity":"low","summary":"x","verifies_finding_id":"999999","traffic_refs":[{"traffic_id":"ex-reverify-1","role":"proof"}]}`), nil)
	if g := res.Flatten(); !strings.Contains(g, "is not a finding in this task") {
		t.Fatalf("out-of-task id not refused: %s", g)
	}

	// verifies_finding_id with no proof to carry is refused, not silently a no-op.
	res, _ = ts.addFinding().Call(context.Background(), json.RawMessage(
		`{"vulnclass":"csrf","severity":"low","summary":"x","verifies_finding_id":"`+strconv.FormatInt(fID, 10)+`"}`), nil)
	if g := res.Flatten(); !strings.Contains(g, "no traffic_refs were provided") {
		t.Fatalf("empty-refs verify not refused: %s", g)
	}
}

// When advisory dedup DOES recognize a re-report, the fresh proof it carried is
// bound to the matched finding instead of being dropped (the old behavior left
// the candidate's traffic nowhere).
func TestReportFindingDuplicateCarriesTrafficToExisting(t *testing.T) {
	prev := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(prev) })

	d := testDB(t)
	ensureTestSecrets(t, d)
	defer d.Close()
	task, err := d.CreateTask("reverify-dedup", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) }()

	tr := p43Capture(t)
	store := evidence.New(d, tr, filepath.Join(t.TempDir(), "evidence"))
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID, ts.worker = d.Exploration(task.ExplorationID), task.ID, "fixture"
	ts.SetFindingRecorder(store)
	assetURL := "https://app.reverify.example.test/newsletter/assinar/"
	p43SeedCaptured(t, tr, "ex-reverify-dedup", assetURL)

	fID, _ := registerBaseFinding(t, ts,
		`{"vulnclass":"csrf","name":"newsletter CSRF","severity":"medium","summary":"newsletter subscribe lacks CSRF token on `+assetURL+`","evidence":"baseline"}`)

	// Force the advisory dedup to recognize the re-report as a duplicate of fID.
	ts.SetTriageClient(stubTriage{dupOf: fID, conf: 0.99})

	before := countTaskFindings(t, d, task.ExplorationID)
	body := `{"vulnclass":"csrf","name":"newsletter CSRF again","severity":"medium","summary":"re-report","evidence":"again","traffic_refs":[{"traffic_id":"ex-reverify-dedup","role":"proof","note":"carried"}]}`
	res, err := ts.addFinding().Call(context.Background(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatalf("dedup call: %v", err)
	}
	got := res.Flatten()
	if !strings.Contains(got, "bound_to_existing") || !strings.Contains(got, "bound 1 traffic ref") {
		t.Fatalf("dedup did not carry traffic to existing: %s", got)
	}
	if after := countTaskFindings(t, d, task.ExplorationID); after != before {
		t.Fatalf("dedup still minted a duplicate: findings %d -> %d", before, after)
	}
	traffic, err := d.GetFindingTraffic(context.Background(), fID)
	if err != nil {
		t.Fatal(err)
	}
	if len(traffic.Bindings) != 1 {
		t.Fatalf("carried proof did not land on original: %d bindings", len(traffic.Bindings))
	}
}
