package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
)

type decoyRecorder struct {
	suspected map[string]string
	err       error
	asked     []string
	task      int64
}

func (*decoyRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("not used")
}

func (r *decoyRecorder) SuspectedDecoys(_ context.Context, taskID int64, ids []string) (map[string]string, error) {
	r.task, r.asked = taskID, ids
	return r.suspected, r.err
}

func TestFindingOnDecoysOnly(t *testing.T) {
	ref := func(id, role string) db.TrafficRef { return db.TrafficRef{TrafficID: id, Role: role} }
	for _, tc := range []struct {
		name  string
		refs  []db.TrafficRef
		err   error
		asked string
		want  string
	}{
		{"every proof", []db.TrafficRef{ref("d1", "proof"), ref("d2", "verification")}, nil, "[d1 d2]", "(fake env; fake api)"},
		{"same reason once", []db.TrafficRef{ref("d1", "proof"), ref("d3", "proof")}, nil, "[d1 d3]", "(fake env)"},
		{"a real control does not help", []db.TrafficRef{ref("d1", "proof"), ref("ok", "baseline")}, nil, "[d1]", "(fake env)"},
		{"nor does a supporting page", []db.TrafficRef{ref("d1", "proof"), ref("ok", "supporting")}, nil, "[d1]", "(fake env)"},
		{"supporting only", []db.TrafficRef{ref("d1", "supporting"), ref("ok", "baseline")}, nil, "[d1]", "(fake env)"},
		{"one proof elsewhere", []db.TrafficRef{ref("d1", "proof"), ref("ok", "proof")}, nil, "[d1 ok]", ""},
		{"baseline only", []db.TrafficRef{ref("d1", "baseline")}, nil, "[]", ""},
		{"no traffic", nil, nil, "[]", ""},
		{"lookup fails", []db.TrafficRef{ref("d1", "proof")}, errors.New("down"), "[d1]", ""},
	} {
		rec := &decoyRecorder{suspected: map[string]string{"d1": "fake env", "d2": "fake api", "d3": "fake env"}, err: tc.err}
		ts := &ToolSet{taskID: 9, findingRecorder: rec}
		got := ts.checkFindingDecoys(context.Background(), "x", tc.refs)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) || fmt.Sprint(rec.asked) != tc.asked {
			t.Errorf("%s: %q, asked %v", tc.name, got, rec.asked)
		}
		if got != "" && (rec.task != 9 || !strings.Contains(got, "cannot close a goal") || !strings.Contains(got, "out-of-band")) {
			t.Errorf("%s: task %d, %q", tc.name, rec.task, got)
		}
	}
	if got := (&ToolSet{}).checkFindingDecoys(context.Background(), "x", []db.TrafficRef{ref("d1", "proof")}); got != "" {
		t.Errorf("no recorder: %q", got)
	}
}

func TestDecoyGoalRefusal(t *testing.T) {
	ctx := context.Background()
	rec := &decoyRecorder{suspected: map[string]string{"d1": "fake env", "d2": "fake api"}}
	ts := &ToolSet{taskID: 9, findingRecorder: rec}
	if got := ts.decoyGoalRefusal(ctx, 3, 4, []string{"d1", "d2"}); !strings.HasPrefix(got, "prove_goal refused: all the proof bound to finding 4") || !strings.Contains(got, "(fake env; fake api)") || !strings.Contains(got, "Goal 3 stays open") || rec.task != 9 {
		t.Errorf("decoys only: %q", got)
	}
	if got := ts.decoyGoalRefusal(ctx, 3, 4, []string{"d1", "ok"}); got != "" {
		t.Errorf("one proof elsewhere: %q", got)
	}
	if got := ts.decoyGoalRefusal(ctx, 3, 4, nil); got != "" {
		t.Errorf("no traffic: %q", got)
	}
	rec.err = errors.New("down")
	if got := ts.decoyGoalRefusal(ctx, 3, 4, []string{"ok"}); !strings.Contains(got, "fail-closed") || !strings.Contains(got, "down") {
		t.Errorf("lookup fails: %q", got)
	}
	if got := (&ToolSet{}).decoyGoalRefusal(ctx, 3, 4, []string{"d1"}); got != "" {
		t.Errorf("no recorder: %q", got)
	}
}

// The whole way: a finding on a decoy is kept with the doubt on record and
// closes no goal until a proof from the application is bound to it.
func TestDecoyFindingDoesNotCloseGoalPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task, err := d.CreateTask("decoy evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	previous := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(previous) })
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	record := func(path, headers, body string) string {
		t.Helper()
		id, err := tr.RecordWireExchange(traffic.WireExchange{TaskID: strconv.FormatInt(task.ID, 10), Method: http.MethodGet, URL: "https://decoy.example.test" + path,
			RequestHead: []byte("GET " + path + " HTTP/1.1\r\nHost: decoy.example.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 200 OK\r\n" + headers + "\r\n"), ResponseBody: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	const app = "Content-Type: text/html\r\nServer: Apache\r\nX-Powered-By: PHP\r\n"
	record("/", app, `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>`)
	for _, p := range []string{"/b", "/c", "/d"} {
		record(p, app, "<p>"+p+"</p>")
	}
	page := record("/a", app, "<p>uid=0(root)</p>")
	decoy := record("/api/v1/storage/export", "Content-Type: application/json\r\n", `{"password":"hunter2"}`)

	store := d.Exploration(task.ExplorationID)
	asset := seedFindingAsset(t, d, task, "https://decoy.example.test/api")
	goal := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "review the storage API"}, "open")
	rec := evidence.New(d, tr, t.TempDir())
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetFindingRecorder(rec)
	ts.SetTrafficProofChecker(rec.TrafficExists)
	report := func(id string) string {
		t.Helper()
		res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"information_disclosure","name":"Storage export","severity":"high","summary":"GET https://decoy.example.test/api/v1/storage/export","asset_ids":[%d],"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, asset, id))
		if res.IsError {
			t.Fatal(res.Flatten())
		}
		return res.Flatten()
	}
	out := report(decoy)
	var saved db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(out, "\n", 2)[1]), &saved); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(saved.FindingID)
	if err != nil || !strings.Contains(out, `"decoy_check":"every exchange cited as proof`) || !strings.HasPrefix(f.Counterevidence, "Decoy check: every exchange") || f.Severity != "high" {
		t.Fatalf("report on a decoy: %s; stored %+v, %v", out, f, err)
	}
	prove := func() (bool, string) {
		res := callGuardTool(t, ts.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"x"}`, goal, saved.NodeID))
		return !res.IsError, res.Flatten()
	}
	if ok, msg := prove(); ok || !strings.Contains(msg, "suspected to be a decoy") || nodeState(t, store, goal) != "open" {
		t.Fatalf("a decoy closed the goal: %s", msg)
	}
	// A page of the application bound as proof is the corroboration asked for.
	if out = report(page); !strings.Contains(out, `"bound_to_existing_finding"`) || strings.Contains(out, "decoy_check") {
		t.Fatalf("second report: %s", out)
	}
	if ok, msg := prove(); !ok || nodeState(t, store, goal) != "met" {
		t.Fatalf("a proof from the application was refused: %s", msg)
	}
}
