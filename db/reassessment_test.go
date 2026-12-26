package db

import (
	"strings"
	"testing"
)

func TestReassessmentSurfaceCategory(t *testing.T) {
	cases := []struct {
		surface string
		reason  string
		score   int
	}{
		{"https://app.example.test/oauth2/token", "important_auth", 45},
		{"https://app.example.test/admin/users", "important_admin", 40},
		{"https://api.example.test/v1/orders", "important_payment", 40},
		{"https://app.example.test/files/upload", "important_upload", 35},
		{"https://app.example.test/graphql", "important_api", 30},
		{"https://app.example.test/swagger/index.html", "important_api", 30},
		{"https://app.example.test/health", "", 0},
		{"https://app.example.test/orders?page=2", "important_payment", 45},
	}
	for _, tc := range cases {
		gotReason, gotScore := reassessmentSurfaceCategory(tc.surface)
		if gotReason != tc.reason || gotScore != tc.score {
			t.Errorf("reassessmentSurfaceCategory(%q) = %q/%d, want %q/%d", tc.surface, gotReason, gotScore, tc.reason, tc.score)
		}
	}
}

func TestReassessmentAssetScoreAndReasons(t *testing.T) {
	score, reasons := reassessmentAssetScore("endpoint", "https://app.test/auth/login", true, true)
	if score != 15+30+45+25 {
		t.Fatalf("score = %d, want %d", score, 115)
	}
	got := joinReassessmentReasons(reasons)
	for _, want := range []string{"new_endpoint", "important_auth", "needs_follow_up"} {
		if !strings.Contains(got, want) {
			t.Errorf("reasons %q missing %q", got, want)
		}
	}
	if generic, _ := reassessmentAssetScore("endpoint", "https://app.test/health", false, false); generic != 15 {
		t.Errorf("generic endpoint score = %d, want 15", generic)
	}
}

func TestRequestReassessmentGoalModePG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment goal plan", "reassess important and new assets", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := "reassess-goal-" + strings.ReplaceAll(t.Name(), "/", "-") + ".test"
	root = strings.ToLower(root)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", root, "test scope"); err != nil {
		t.Fatal(err)
	}
	host := "api." + root
	oldImportant, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://" + host + "/admin/users", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	oldGeneric, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://" + host + "/health", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET created_at=$2::timestamptz - interval '1 day' WHERE root_domain=$1 OR domain=$1 OR domain LIKE $3`, root, task.CreatedAt, "%."+root); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_asset_links SET created_at=$2::timestamptz - interval '1 day'
WHERE task_id=$1 AND asset_id IN (SELECT id FROM assets WHERE root_domain=$3 OR domain=$3 OR domain LIKE $4)`,
		task.ID, task.CreatedAt, root, "%."+root); err != nil {
		t.Fatal(err)
	}
	newEndpoint, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://" + host + "/auth/login", Method: "POST", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	newSubdomain, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: "new." + root, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET created_at=now() WHERE id IN ($1,$2)`, newEndpoint, newSubdomain); err != nil {
		t.Fatal(err)
	}
	_ = oldImportant
	_ = oldGeneric

	plan, err := as.RequestReassessment(task.ID, "operator", 10)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Mode != TaskModeGoal || plan.RequestedAt.IsZero() || plan.Reopened != 0 {
		t.Fatalf("unexpected plan metadata: %+v", plan)
	}
	if plan.NewAssets < 2 {
		t.Fatalf("new assets = %d, plan=%+v", plan.NewAssets, plan)
	}
	foundNew, foundImportant, foundGeneric := false, false, false
	for _, item := range plan.Items {
		if item.Action != ReassessmentTargetAsset {
			t.Errorf("goal-mode item action = %q, want target_asset: %+v", item.Action, item)
		}
		low := strings.ToLower(item.Surface)
		if strings.Contains(low, "/auth/login") && item.New && strings.Contains(item.Reason, "new_endpoint") {
			foundNew = true
		}
		if strings.Contains(low, "/admin/users") && !item.New && strings.Contains(item.Reason, "important_admin") {
			foundImportant = true
		}
		if strings.Contains(low, "/health") {
			foundGeneric = true
		}
	}
	if !foundNew || !foundImportant || foundGeneric {
		t.Fatalf("plan items new=%v important=%v generic=%v: %+v", foundNew, foundImportant, foundGeneric, plan.Items)
	}
	latest, err := as.LatestReassessmentPlan(task.ID)
	if err != nil || latest.RequestedAt.IsZero() || len(latest.Items) != len(plan.Items) {
		t.Fatalf("latest plan mismatch: %+v err=%v", latest, err)
	}

	// A second request with a small limit still bounds the result and records
	// the omitted candidates; the new asset baseline has advanced.
	second, err := as.RequestReassessment(task.ID, "operator", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Items) != 1 || second.Candidates < 1 || second.Omitted != second.Candidates-len(second.Items) || second.NewAssets != 0 {
		t.Fatalf("bounded second plan: %+v", second)
	}
	if !second.BaselineAt.Equal(plan.RequestedAt) {
		t.Fatalf("second baseline = %v, want first requested_at %v", second.BaselineAt, plan.RequestedAt)
	}
}

func TestRequestReassessmentReopensCoverageCellsPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment coverage plan", "reopen completed important cells", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "web_api",
	})
	if err != nil {
		t.Fatal(err)
	}
	root := "reassess-cov-" + strings.ReplaceAll(t.Name(), "/", "-") + ".test"
	root = strings.ToLower(root)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", root, "test scope"); err != nil {
		t.Fatal(err)
	}
	host := "api." + root
	surface := "https://" + host + "/admin/users"
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: surface, Method: "GET", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET created_at=$2::timestamptz - interval '1 day' WHERE root_domain=$1 OR domain=$1 OR domain LIKE $3`, root, task.CreatedAt, "%."+root); err != nil {
		t.Fatal(err)
	}
	if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
		t.Fatal(err)
	}
	var cleanID, vulnerableID, waivedID, deviceID int64
	row := func(query string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(query, args...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	cleanID = row(`SELECT id FROM coverage_frontier WHERE task_id=$1 AND surface=$2 AND risk_area='authn_authz' AND actor=''`, task.ID, surface)
	vulnerableID = row(`SELECT id FROM coverage_frontier WHERE task_id=$1 AND surface=$2 AND risk_area='injection' AND actor=''`, task.ID, surface)
	waivedID = row(`SELECT id FROM coverage_frontier WHERE task_id=$1 AND surface=$2 AND risk_area='idor_bola' AND actor=''`, task.ID, surface)
	deviceID = row(`SELECT id FROM coverage_frontier WHERE task_id=$1 AND surface=$2 AND risk_area='ssrf' AND actor=''`, task.ID, surface)
	if _, err := d.Exec(`UPDATE coverage_frontier SET state='verified_clean' WHERE id=$1`, cleanID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE coverage_frontier SET state='vulnerable' WHERE id=$1`, vulnerableID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE coverage_frontier SET state='waived', waiver_reason='accepted', waived_by='operator' WHERE id=$1`, waivedID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE coverage_frontier SET state='verified_clean', requires_device=true WHERE id=$1`, deviceID); err != nil {
		t.Fatal(err)
	}

	plan, err := as.RequestReassessment(task.ID, "operator", 10)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Reopened != 2 {
		t.Fatalf("reopened = %d, want 2 (clean + vulnerable important cells): %+v", plan.Reopened, plan)
	}
	reopenedRisks := map[string]bool{}
	for _, item := range plan.Items {
		if item.Action == ReassessmentReopenCell && strings.EqualFold(item.Surface, surface) {
			reopenedRisks[item.RiskArea] = true
		}
	}
	if !reopenedRisks["authn_authz"] || !reopenedRisks["injection"] {
		t.Fatalf("reopened risks = %v, plan=%+v", reopenedRisks, plan)
	}
	state := func(id int64) string {
		var st string
		if err := d.QueryRow(`SELECT state FROM coverage_frontier WHERE id=$1`, id).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if state(cleanID) != FrontierStateUntested || state(vulnerableID) != FrontierStateUntested {
		t.Fatalf("reopened states = %q/%q, want untested/untested", state(cleanID), state(vulnerableID))
	}
	if state(waivedID) != FrontierStateWaived || state(deviceID) != FrontierStateVerifiedClean {
		t.Fatalf("excluded cells changed: waived=%q device=%q", state(waivedID), state(deviceID))
	}
}

func TestReassessmentScopeAndCasePG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment scope guard", "only current scope and case-sensitive routes", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "web_api",
	})
	if err != nil {
		t.Fatal(err)
	}
	root := "reassess-scope-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")) + ".test"
	otherRoot := "reassess-out-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")) + ".test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain IN ($1,$2) OR domain IN ($1,$2) OR domain LIKE $3 OR domain LIKE $4 OR url LIKE $3 OR url LIKE $4`,
			root, otherRoot, "%."+root+"%", "%."+otherRoot+"%")
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	scopeRow, err := as.AddOperatorScope(task.ID, "root_domain", root, "test scope")
	if err != nil {
		t.Fatal(err)
	}
	outScope, err := as.AddOperatorScope(task.ID, "root_domain", otherRoot, "removable scope")
	if err != nil {
		t.Fatal(err)
	}
	inSurface := "https://api." + root + "/admin/Reports"
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: inSurface, Method: "GET", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	outSurface := "https://api." + otherRoot + "/admin/Secret"
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: outSurface, Method: "GET", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
		t.Fatal(err)
	}
	// Remove the out-of-scope grant after its completed cells were materialized.
	if outScope.ID == 0 {
		rows, err := as.ListTaskScope(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.Kind == "root_domain" && row.Domain == otherRoot {
				outScope = row
				break
			}
		}
	}
	if outScope.ID == 0 {
		t.Fatalf("out-of-scope row not found in task scope")
	}
	if ok, err := as.DeleteTaskScope(task.ID, outScope.ID); err != nil || !ok {
		t.Fatalf("delete out scope: %v %v", ok, err)
	}
	if _, err := d.Exec(`UPDATE assets SET created_at=now() - interval '1 day' WHERE root_domain IN ($1,$2) OR domain IN ($1,$2) OR domain LIKE $3 OR domain LIKE $4`,
		root, otherRoot, "%."+root+"%", "%."+otherRoot+"%"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_asset_links SET created_at=now() - interval '1 day' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE coverage_frontier SET state='verified_clean' WHERE task_id=$1 AND surface=$2`, task.ID, inSurface); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE coverage_frontier SET state='verified_clean' WHERE task_id=$1 AND surface=$2`, task.ID, outSurface); err != nil {
		t.Fatal(err)
	}
	// Asset-less completed cell must remain eligible (legacy/synthetic surface).
	assetlessSurface := "https://legacy." + root + "/admin/Console"
	if _, err := d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, state)
VALUES ($1,$2,'authn_authz','','','verified_clean')`, task.ID, assetlessSurface); err != nil {
		t.Fatal(err)
	}
	// A distinct case-variant endpoint is a separate asset and must not be suppressed by the completed cell.
	caseSurface := "https://api." + root + "/admin/reports"
	caseID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: caseSurface, Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET created_at=now() WHERE id=$1`, caseID); err != nil {
		t.Fatal(err)
	}
	_ = scopeRow

	plan, err := as.RequestReassessment(task.ID, "scope check", 20)
	if err != nil {
		t.Fatal(err)
	}
	foundIn, foundOut, foundAssetless, foundCase := false, false, false, false
	for _, item := range plan.Items {
		switch item.Surface {
		case inSurface:
			foundIn = true
		case outSurface:
			foundOut = true
		case assetlessSurface:
			foundAssetless = true
		case caseSurface:
			foundCase = true
		}
	}
	if !foundIn || !foundAssetless || !foundCase {
		t.Fatalf("eligible targets missing: in=%v assetless=%v case=%v plan=%+v", foundIn, foundAssetless, foundCase, plan.Items)
	}
	if foundOut {
		t.Fatalf("out-of-scope completed cell was selected: %+v", plan.Items)
	}
	var outState string
	if err := d.QueryRow(`SELECT state FROM coverage_frontier WHERE task_id=$1 AND surface=$2`, task.ID, outSurface).Scan(&outState); err != nil {
		t.Fatal(err)
	}
	if outState != FrontierStateVerifiedClean {
		t.Fatalf("out-of-scope cell state changed to %q", outState)
	}
}

func TestDeliverReassessmentHintIdempotentAndGoalPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment handoff", "handoff retry and goal creation", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := "reassess-handoff-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")) + ".test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", root, "test scope"); err != nil {
		t.Fatal(err)
	}
	endpoint := "https://api." + root + "/auth/login"
	assetID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: endpoint, Method: "POST", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := as.RequestReassessment(task.ID, "operator", 5)
	if err != nil {
		t.Fatal(err)
	}
	if plan.HintID != 0 || plan.GoalID != 0 {
		t.Fatalf("new plan already has handoff ids: %+v", plan)
	}
	delivered, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED test", []int64{assetID}, "Reassess selected targets")
	if err != nil {
		t.Fatal(err)
	}
	if delivered.HintID <= 0 || delivered.GoalID <= 0 {
		t.Fatalf("delivered plan missing ids: %+v", delivered)
	}
	again, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED test", []int64{assetID}, "Reassess selected targets")
	if err != nil {
		t.Fatal(err)
	}
	if again.HintID != delivered.HintID || again.GoalID != delivered.GoalID {
		t.Fatalf("repeat delivery changed ids: %+v -> %+v", delivered, again)
	}
	var hints, goals, anchors int
	if err := d.QueryRow(`SELECT
 (SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'text'=$2),
 (SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open'),
 (SELECT COUNT(*) FROM exploration_anchors WHERE node_id=$3)`, task.ExplorationID, "REASSESSMENT REQUESTED test", delivered.HintID).Scan(&hints, &goals, &anchors); err != nil {
		t.Fatal(err)
	}
	if hints != 1 || goals != 1 || anchors != 1 {
		t.Fatalf("handoff rows hints=%d goals=%d anchors=%d, want 1/1/1", hints, goals, anchors)
	}
	latest, err := as.LatestReassessmentPlan(task.ID)
	if err != nil || latest.HintID != delivered.HintID || latest.GoalID != delivered.GoalID {
		t.Fatalf("latest plan lost handoff ids: %+v err=%v", latest, err)
	}
}
