package db

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestCoverageEpochsNext(t *testing.T) {
	at := func(inputs string, bounds ...int64) coverageEpochs {
		return coverageEpochs{Bounds: bounds, Inputs: inputs}
	}
	for _, c := range []struct {
		name           string
		from           coverageEpochs
		inputs         string
		newest         int64
		open, lateOpen int
		want           coverageEpochs
	}{
		{"no cell yet", coverageEpochs{}, "a", 0, 0, 0, coverageEpochs{}},
		{"first look", coverageEpochs{}, "a", 7, 0, 7, at("a", 7)},
		{"still open", at("a", 7), "a", 9, 1, 2, at("a", 7)},
		{"covered, nothing new", at("a", 7), "a", 9, 0, 0, at("a", 7)},
		{"covered, new cells", at("a", 7), "a", 9, 0, 2, at("a", 7, 9)},
		{"last epoch", at("a", 1, 2, 3, 4), "a", 9, 0, 2, at("a", 1, 2, 3, 4)},
		{"the operator changed the task", at("a", 1, 2, 3, 4), "b", 9, 3, 2, at("b", 9)},
	} {
		if got := c.from.next(c.inputs, c.newest, c.open, c.lateOpen); !slices.Equal(got.Bounds, c.want.Bounds) || got.Inputs != c.want.Inputs {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	if (coverageEpochs{}).late(1) || at("a", 7).late(7) || !at("a", 3, 7).late(8) {
		t.Error("a cell is late above the last bound only, and never without an epoch")
	}
}

// Late cells stay open cells, come last and gate nothing.
func TestFrontierSummaryLateCells(t *testing.T) {
	cell := func(surface string, late, device bool, state string) FrontierCell {
		return FrontierCell{Surface: surface, RiskArea: "injection", State: state, Late: late, RequiresDevice: device}
	}
	r := BuildFrontierSummary(TaskModeCoverage, "", []string{"injection"}, []FrontierCell{
		cell("a-late", true, false, FrontierStateUntested), cell("b", false, false, FrontierStateUntested),
		cell("c-late-device", true, true, FrontierStateRunning), cell("d-late-done", true, false, FrontierStateVerifiedClean),
		cell("e-device", false, true, FrontierStateUntested),
	}, 10)
	if r.OpenCount != 4 || r.LateOpenCount != 2 || r.LateStaticOpenCount != 1 || r.BlockingOpenCountForDevice(false) != 1 || r.BlockingOpenCountForDevice(true) != 2 {
		t.Errorf("%+v", r)
	}
	if r.TopUncovered[0].Surface != "b" || r.TopUncovered[1].Surface != "a-late" {
		t.Errorf("order: %+v", r.TopUncovered)
	}
}

func TestSaysMissingAuth(t *testing.T) {
	for _, s := range []string{
		"No credentials were provided", "needs a second user account", "Requires authentication", "login required", "without a valid session",
		"every request got 401", "HTTP 401 on all routes", "admin account not available", "we are not logged in", "missing access token",
	} {
		if !saysMissingAuth(s) {
			t.Errorf("%q says that an account is missing", s)
		}
	}
	for _, s := range []string{
		"", "no login needed", "no authentication is required", "does not require a login", "doesn't need credentials", "timeout after 4010 ms",
		"the login form was tested", "session cookie is random", "rate limited", "needs more payloads", "port 4401 is closed",
	} {
		if saysMissingAuth(s) {
			t.Errorf("%q does not say that an account is missing", s)
		}
	}
}

func TestBuildCoverageResidual(t *testing.T) {
	cells := []FrontierCell{
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:get", State: FrontierStateUntested},
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:post", State: FrontierStateUntested},
		{Surface: "https://a.test/x", RiskArea: "idor_bola", State: FrontierStateUntested},
	}
	rep := BuildFrontierSummary(TaskModeCoverage, "", nil, cells, 10)
	follow := func(outcome, vector, reason, actor string) CoverageEntry {
		return CoverageEntry{Surface: "https://a.test/x", RiskArea: "injection", Vector: vector, Outcome: outcome, Reason: reason, Actor: actor}
	}
	why := func(entries []CoverageEntry, account bool) string {
		r := buildCoverageResidual(rep, entries, account, true)
		out := ""
		for _, c := range r.Cells {
			out += fmt.Sprintf("%s %s=%s ", c.RiskArea, c.Vector, c.Disposition)
		}
		if r.Counts[DispositionBlockedMissingAuth]+r.Counts[DispositionUntestedAtFinish] != len(cells) {
			t.Errorf("counts %v", r.Counts)
		}
		return out
	}
	const none = "injection http:get=untested_at_finish injection http:post=untested_at_finish "
	for _, c := range []struct {
		name    string
		entries []CoverageEntry
		account bool
		want    string
	}{
		{"no account", nil, false, "idor_bola =blocked_missing_auth " + none},
		{"an account of the operator", nil, true, "idor_bola =untested_at_finish " + none},
		{"an account that a worker used", []CoverageEntry{follow(OutcomeNoIssueFound, "http:put", "", "alice")}, false, "idor_bola =untested_at_finish " + none},
		{"anonymous is no account", []CoverageEntry{follow(OutcomeNoIssueFound, "http:put", "", "Anon")}, false, "idor_bola =blocked_missing_auth " + none},
		{"a worker said so of one method", []CoverageEntry{follow(OutcomeNeedsFollowUp, "http:post", "login required", "")}, true,
			"injection http:post=blocked_missing_auth injection http:get=untested_at_finish idor_bola =untested_at_finish "},
		{"only a follow-up counts", []CoverageEntry{follow(OutcomeNoIssueFound, "http:post", "login required", "")}, true, "idor_bola =untested_at_finish " + none},
	} {
		if got := why(c.entries, c.account); !sameWords(got, c.want) {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}

	// Actor-scoped blockers must not spill over to another actor on the same cell,
	// while generic risk classes remain actor-independent.
	actorCells := []FrontierCell{
		{Surface: "https://a.test/x", RiskArea: "idor_bola", Vector: "http:get", Actor: "alice", State: FrontierStateUntested},
		{Surface: "https://a.test/x", RiskArea: "idor_bola", Vector: "http:get", Actor: "bob", State: FrontierStateUntested},
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:get", Actor: "", State: FrontierStateUntested},
	}
	actorRep := BuildFrontierSummary(TaskModeCoverage, "", nil, actorCells, 10)
	res := buildCoverageResidual(actorRep, []CoverageEntry{
		{Surface: "https://a.test/x", RiskArea: "idor_bola", Vector: "http:get", Actor: "alice", Outcome: OutcomeNeedsFollowUp, Reason: "missing session"},
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:get", Actor: "alice", Outcome: OutcomeNeedsFollowUp, Reason: "login required"},
	}, true, true)
	got := map[string]string{}
	for _, c := range res.Cells {
		got[c.RiskArea+":"+c.Actor] = c.Disposition
	}
	if got["idor_bola:alice"] != DispositionBlockedMissingAuth || got["idor_bola:bob"] != DispositionUntestedAtFinish || got["injection:"] != DispositionBlockedMissingAuth {
		t.Errorf("actor-scoped blocker mismatch: %+v", got)
	}
}

func sameWords(a, b string) bool {
	return slices.Equal(slices.Sorted(strings.FieldsSeq(a)), slices.Sorted(strings.FieldsSeq(b)))
}

// Routes found on the way do not move the bar for ever, the operator can, and a
// revived run starts again.
func TestCoverageEpochsPG(t *testing.T) {
	f := newMethodFixture(t, "epochs.test", "GET")
	look := func(when string, epoch, blocking, late int) *CoverageFrontierReport {
		t.Helper()
		f.refresh()
		r, err := f.as.CoverageFrontierSummary(f.task, MaxFrontierCellsPerTask)
		if err != nil {
			t.Fatal(err)
		}
		if r.Epoch != epoch || r.BlockingOpenCountForDevice(false) != blocking || r.LateOpenCount != late {
			t.Fatalf("%s: epoch %d, %d blocking, %d late; want %d, %d, %d", when, r.Epoch, r.BlockingOpenCountForDevice(false), r.LateOpenCount, epoch, blocking, late)
		}
		return r
	}
	closeEpoch := func() {
		t.Helper()
		epochs, err := readCoverageEpochs(f.d, f.task)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.d.Exec(`UPDATE coverage_frontier SET state='verified_clean' WHERE task_id=$1 AND id<=$2`, f.task, epochs.last()); err != nil {
			t.Fatal(err)
		}
	}
	f.refresh()
	first, err := f.as.CoverageFrontierSummary(f.task, MaxFrontierCellsPerTask)
	if err != nil || first.Epoch != 1 || first.LateOpenCount != 0 || first.OpenCount == 0 {
		t.Fatalf("%+v %v", first, err)
	}
	blocking := first.OpenCount
	for i, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		f.addMethods(method)
		look("a new method", i+1, blocking, 1)
		closeEpoch()
		if blocking = 1; i+1 < MaxCoverageEpochs {
			look("the next epoch", i+2, blocking, 0)
		}
	}
	look("after the last epoch", MaxCoverageEpochs, 0, 1)
	residual, err := f.as.CoverageResidual(f.task)
	if err != nil || residual.Finished || residual.Late != 1 || len(residual.Cells) != 1 || residual.Cells[0].Vector != "http:delete" || residual.Cells[0].Disposition != DispositionUntestedAtFinish {
		t.Fatalf("%+v %v", residual, err)
	}
	// Another reader sees the same bar without a refresh, another task has its own.
	other := newMethodFixture(t, "epochs-other.test", "GET")
	other.refresh()
	if r, err := other.as.CoverageFrontierSummary(other.task, 5); err != nil || r.Epoch != 1 {
		t.Fatalf("%+v %v", r, err)
	}

	if _, err := f.as.AddOperatorScope(f.task, "subdomain", "more.epochs.test", "added later"); err != nil {
		t.Fatal(err)
	}
	f.refresh()
	r, err := f.as.CoverageFrontierSummary(f.task, MaxFrontierCellsPerTask)
	if err != nil || r.Epoch != 1 || r.LateOpenCount != 0 || r.BlockingOpenCountForDevice(false) != r.StaticOpenCount || r.StaticOpenCount == 0 {
		t.Fatalf("after a scope of the operator: %+v %v", r, err)
	}

	f.addMethods("OPTIONS")
	look("late again", 1, r.StaticOpenCount, 1)
	if err := f.d.ResetCoverageEpochs(f.task); err != nil {
		t.Fatal(err)
	}
	look("a revived run", 1, r.StaticOpenCount+1, 0)

	if err := f.d.DeleteTask(f.task); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := f.d.QueryRow(`SELECT COUNT(*) FROM settings WHERE key=$1`, coverageEpochKey(f.task)).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d settings left, %v", left, err)
	}
}

// A cell that gains a method stays in its epoch: a newer one in its place would
// leave the bar untested.
func TestCellKeepsItsEpochWhenItGainsAMethodPG(t *testing.T) {
	f := newMethodFixture(t, "epoch-method.test")
	var old int64
	if err := f.d.QueryRow(`INSERT INTO coverage_frontier(task_id, surface, risk_area, stagnation_count) VALUES ($1,$2,'injection',2) RETURNING id`, f.task, f.url).Scan(&old); err != nil {
		t.Fatal(err)
	}
	f.refresh()
	f.addMethods("GET", "POST")
	f.refresh()
	f.expect("with methods", "injection http:get untested", "injection http:post untested", "route_discovery  untested")
	var kept, asset int64
	var stalls int
	if err := f.d.QueryRow(`SELECT id, stagnation_count, COALESCE(asset_id,0) FROM coverage_frontier WHERE task_id=$1 AND surface=$2 AND risk_area='injection' ORDER BY id LIMIT 1`, f.task, f.url).Scan(&kept, &stalls, &asset); err != nil {
		t.Fatal(err)
	}
	if kept != old || stalls != 2 || asset == 0 {
		t.Fatalf("cell %d with %d stalls and asset %d, want cell %d", kept, stalls, asset, old)
	}
	epochs, err := readCoverageEpochs(f.d, f.task)
	if err != nil || len(epochs.Bounds) != 1 || epochs.late(kept) {
		t.Fatalf("%+v %v", epochs, err)
	}
}
