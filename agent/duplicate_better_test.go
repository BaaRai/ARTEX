package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// improvingRecorder is a recorder that can compare a duplicate with the finding.
type improvingRecorder struct {
	duplicateBindRecorder
	better   []string
	err      error
	evidence []string
	compared []int64
	taskIDs  []int64
}

func (r *improvingRecorder) BindBetterForTask(_ context.Context, taskID, findingID int64, _ []db.TrafficRef, evidence string) ([]string, error) {
	r.taskIDs, r.compared, r.evidence = append(r.taskIDs, taskID), append(r.compared, findingID), append(r.evidence, evidence)
	return r.better, r.err
}

func TestImproveDuplicate(t *testing.T) {
	refs := []db.TrafficRef{{TrafficID: "x", Role: "proof"}}
	call := func(rec FindingRecorder, refs []db.TrafficRef, doubt string) map[string]any {
		ts := &ToolSet{taskID: 7}
		ts.SetFindingRecorder(rec)
		res := map[string]any{"evidence_status": "duplicate_not_registered"}
		ts.improveDuplicate(context.Background(), res, 42, "new proof", refs, doubt)
		return res
	}
	rec := &improvingRecorder{better: []string{db.BetterProofTraffic, db.BetterControlTraffic}}
	res := call(rec, refs, "")
	if res["duplicate_status"] != DupBetter || len(res["better"].([]string)) != 2 || res["evidence_status"] != "duplicate_not_registered" || !strings.Contains(res["better_note"].(string), "after the earlier evidence") {
		t.Fatalf("better duplicate: %v", res)
	}
	if len(rec.compared) != 1 || rec.compared[0] != 42 || rec.taskIDs[0] != 7 || rec.evidence[0] != "new proof" || len(rec.ids) != 0 {
		t.Fatalf("recorder calls: %+v", rec)
	}
	for name, tc := range map[string]struct {
		rec   FindingRecorder
		refs  []db.TrafficRef
		doubt string
		asked int
	}{
		"nothing better":     {&improvingRecorder{}, refs, "", 1},
		"error":              {&improvingRecorder{better: rec.better, err: errors.New("no")}, refs, "", 1},
		"doubtful report":    {&improvingRecorder{better: rec.better}, refs, "the control shows the same", 0},
		"no traffic":         {&improvingRecorder{better: rec.better}, nil, "", 0},
		"recorder too small": {&duplicateBindRecorder{}, refs, "", 0},
		"no recorder":        {nil, refs, "", 0},
	} {
		res := call(tc.rec, tc.refs, tc.doubt)
		if len(res) != 1 {
			t.Errorf("%s: the duplicate answer changed: %v", name, res)
		}
		if r, ok := tc.rec.(*improvingRecorder); ok && len(r.compared) != tc.asked {
			t.Errorf("%s: compared %d times, want %d", name, len(r.compared), tc.asked)
		}
	}
}

// Both ways to recognise a duplicate, the fingerprint and the triage model,
// compare it with the finding, and the traffic is bound as before either way.
func TestDuplicateReportsAreComparedWithTheFinding(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("better duplicate", "compare duplicates", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	previous := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(previous) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	first := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable to boolean SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatal(res.Flatten())
	}
	id := findingNodes(t, ts)[0].FindingID
	rec := &improvingRecorder{better: []string{db.BetterProofTraffic}}
	ts.SetFindingRecorder(rec)
	refs := `,"evidence":"dump of users","traffic_refs":[{"traffic_id":"x-1","role":"proof"}]}`
	byFingerprint := callGuardTool(t, ts.addFinding(), `{"vulnclass":"sqli","severity":"high","name":"Again","summary":"SQL injection on https://target.lab.local/api/login?user=x"`+refs).Flatten()
	ts.SetTriageClient(dupTriageClient{target: id})
	byModel := callGuardTool(t, ts.addFinding(), `{"vulnclass":"sqli","severity":"high","name":"Sign-in SQL injection","summary":"The sign-in form is injectable"`+refs).Flatten()
	for name, text := range map[string]string{"fingerprint": byFingerprint, "triage_confidence": byModel} {
		if !strings.Contains(text, name) || !strings.Contains(text, `"duplicate_status":"DUP_BETTER"`) || !strings.Contains(text, `"better":["proof_traffic"]`) ||
			!strings.Contains(text, `"traffic_refs_status":"bound_to_existing_finding"`) || !strings.Contains(text, "duplicate_not_registered") {
			t.Errorf("%s: %s", name, text)
		}
	}
	if len(rec.compared) != 2 || rec.compared[0] != id || rec.compared[1] != id || rec.evidence[1] != "dump of users" || len(rec.ids) != 2 {
		t.Fatalf("recorder calls: %+v", rec)
	}
	if n := len(findingNodes(t, ts)); n != 1 {
		t.Fatalf("%d findings, want 1", n)
	}
}

func TestFindingRunsInBrowser(t *testing.T) {
	for class, want := range map[string]bool{"Stored XSS": true, "cross-site scripting": true, "SQLi": false, "": false} {
		if got := FindingRunsInBrowser(class, ""); got != want {
			t.Errorf("%q: %t", class, got)
		}
	}
	if !FindingRunsInBrowser("", "reflected xss in q") {
		t.Error("the summary decides without a class")
	}
}
