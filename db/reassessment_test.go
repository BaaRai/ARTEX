package db

import (
	"errors"
	"strings"
	"testing"
	"time"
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

	// A second request reuses the pending handoff instead of replacing it.
	pending, err := as.RequestReassessment(task.ID, "operator", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !pending.RequestedAt.Equal(plan.RequestedAt) || len(pending.Items) != len(plan.Items) {
		t.Fatalf("pending plan was replaced: first=%+v pending=%+v", plan, pending)
	}
	// Deliver the handoff, then a bounded request advances the baseline.
	anchors := make([]int64, 0, len(plan.Items))
	for _, item := range plan.Items {
		if item.AssetID > 0 {
			anchors = append(anchors, item.AssetID)
		}
	}
	if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED bounded test", anchors, "Reassess selected targets", plan.RequestedAt); err != nil {
		t.Fatal(err)
	}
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
	// An asset-less completed cell for a removed grant must not be reopened.
	removedAssetless := "https://legacy." + otherRoot + "/admin/Console"
	if _, err := d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, state)
VALUES ($1,$2,'authn_authz','','','verified_clean')`, task.ID, removedAssetless); err != nil {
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
	foundIn, foundOut, foundAssetless, foundCase, foundRemovedAssetless := false, false, false, false, false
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
		case removedAssetless:
			foundRemovedAssetless = true
		}
	}
	if !foundIn || !foundAssetless || !foundCase {
		t.Fatalf("eligible targets missing: in=%v assetless=%v case=%v plan=%+v", foundIn, foundAssetless, foundCase, plan.Items)
	}
	if foundOut || foundRemovedAssetless {
		t.Fatalf("out-of-scope completed cell was selected: out=%v assetless=%v items=%+v", foundOut, foundRemovedAssetless, plan.Items)
	}
	var outState, removedState string
	if err := d.QueryRow(`SELECT state FROM coverage_frontier WHERE task_id=$1 AND surface=$2`, task.ID, outSurface).Scan(&outState); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT state FROM coverage_frontier WHERE task_id=$1 AND surface=$2`, task.ID, removedAssetless).Scan(&removedState); err != nil {
		t.Fatal(err)
	}
	if outState != FrontierStateVerifiedClean || removedState != FrontierStateVerifiedClean {
		t.Fatalf("out-of-scope cell states changed: %q / %q", outState, removedState)
	}
}

func TestReassessmentScopeMatcherResetAndAppPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment empty scope guard", "empty scope excludes asset-less cells; app scope admits android surfaces", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "web_api",
	})
	if err != nil {
		t.Fatal(err)
	}
	root := "reassess-empty-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")) + ".test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", root, "temporary scope"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	emptySurface := "https://legacy." + root + "/admin/Console"
	if _, err := d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, state)
VALUES ($1,$2,'authn_authz','','','verified_clean')`, task.ID, emptySurface); err != nil {
		t.Fatal(err)
	}
	emptyPlan, err := as.RequestReassessment(task.ID, "no scope", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(emptyPlan.Items) != 0 {
		t.Fatalf("empty scope selected asset-less cells: %+v", emptyPlan.Items)
	}
	var emptyState string
	if err := d.QueryRow(`SELECT state FROM coverage_frontier WHERE task_id=$1 AND surface=$2`, task.ID, emptySurface).Scan(&emptyState); err != nil {
		t.Fatal(err)
	}
	if emptyState != FrontierStateVerifiedClean {
		t.Fatalf("empty scope reopened cell to %q, want %q", emptyState, FrontierStateVerifiedClean)
	}

	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.lab", "app scope"); err != nil {
		t.Fatal(err)
	}
	appSurface := "android:com.example.lab/.MainActivity"
	if _, err := d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, state)
VALUES ($1,$2,'exported_component','app:external','activity','verified_clean')`, task.ID, appSurface); err != nil {
		t.Fatal(err)
	}
	appPlan, err := as.RequestReassessment(task.ID, "app scope", 10)
	if err != nil {
		t.Fatal(err)
	}
	foundApp := false
	for _, item := range appPlan.Items {
		if item.Surface == appSurface && item.Action == ReassessmentReopenCell {
			foundApp = true
		}
	}
	if !foundApp {
		t.Fatalf("app scope did not select android cell: %+v", appPlan.Items)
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
	delivered, hintCreated, goalCreated, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED test", []int64{assetID}, "Reassess selected targets", plan.RequestedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !hintCreated || !goalCreated {
		t.Fatalf("first delivery flags hint=%v goal=%v, want true/true", hintCreated, goalCreated)
	}
	if delivered.HintID <= 0 || delivered.GoalID <= 0 {
		t.Fatalf("delivered plan missing ids: %+v", delivered)
	}
	again, hintCreated2, goalCreated2, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED test", []int64{assetID}, "Reassess selected targets", plan.RequestedAt)
	if err != nil {
		t.Fatal(err)
	}
	if hintCreated2 || goalCreated2 {
		t.Fatalf("repeat delivery flags hint=%v goal=%v, want false/false", hintCreated2, goalCreated2)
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
	// Delivery is bound to the plan revision that selected the work.
	if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED test", []int64{assetID}, "Reassess selected targets", plan.RequestedAt.Add(-time.Second)); !errors.Is(err, ErrReassessmentInvalid) {
		t.Fatalf("delivery with wrong requested_at error = %v, want ErrReassessmentInvalid", err)
	}
}

func TestRequestReassessmentConcurrentPendingPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment concurrent pending", "two concurrent requests reuse one plan", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := "reassess-concurrent-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")) + ".test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", root, "test scope"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://api." + root + "/auth/login", Method: "POST", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	type result struct {
		plan *ReassessmentPlan
		err  error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			p, err := as.RequestReassessment(task.ID, "concurrent", 5)
			results <- result{p, err}
		}()
	}
	close(start)
	var plans []*ReassessmentPlan
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		plans = append(plans, r.plan)
	}
	if !plans[0].RequestedAt.Equal(plans[1].RequestedAt) || len(plans[0].Items) != len(plans[1].Items) || len(plans[0].Items) == 0 {
		t.Fatalf("concurrent requests did not reuse one pending plan: %+v / %+v", plans[0], plans[1])
	}
}

func TestRequestReassessmentRevokedScopeDoesNotReusePendingPlanPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment revoked scope", "revoke scope before pending handoff", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := "reassess-revoked-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")) + ".test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	scope, err := as.AddOperatorScope(task.ID, "root_domain", root, "test scope")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://api." + root + "/auth/login", Method: "POST", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	plan, err := as.RequestReassessment(task.ID, "operator", 5)
	if err != nil || len(plan.Items) == 0 {
		t.Fatalf("initial plan = %+v err=%v", plan, err)
	}
	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	scopeID := scope.ID
	if scopeID == 0 {
		for _, row := range rows {
			if row.Kind == "root_domain" && row.Domain == root {
				scopeID = row.ID
			}
		}
	}
	if scopeID == 0 {
		t.Fatal("could not find created root_domain scope row")
	}
	removed, err := as.DeleteTaskScope(task.ID, scopeID)
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatalf("scope row %d was not deleted (scope=%+v)", scope.ID, scope)
	}
	rows, err = as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.ID == scopeID {
			t.Fatalf("scope row %d still exists after deletion: %+v", scopeID, row)
		}
	}
	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM task_scope WHERE task_id=$1 AND kind IN ('root_domain','subdomain','exact_host')`, task.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count > 0 {
		t.Fatalf("task still has %d declared domain scope rows after deleting root scope", count)
	}
	if plan, err := as.RequestReassessment(task.ID, "operator", 5); !errors.Is(err, ErrReassessmentInvalid) {
		t.Fatalf("revoked pending plan reused: plan=%+v err=%v", plan, err)
	}
	var hints int
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2`, task.ExplorationID, KindHint).Scan(&hints); err != nil {
		t.Fatal(err)
	}
	if hints != 0 {
		t.Fatalf("revoked scope created %d hint nodes", hints)
	}
	var planCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM settings WHERE key=$1`, reassessmentPlanKey(task.ID)).Scan(&planCount); err != nil {
		t.Fatal(err)
	}
	if planCount != 1 {
		t.Fatalf("revoked scope changed the saved plan rows: %d, want original plan only", planCount)
	}
	if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED revoked", nil, "", plan.RequestedAt); !errors.Is(err, ErrReassessmentInvalid) {
		t.Fatalf("revoked pending plan delivered a hint: %v", err)
	}
	if _, err := as.AddOperatorScope(task.ID, "root_domain", root, "restored test scope"); err != nil {
		t.Fatal(err)
	}
	restored, err := as.RequestReassessment(task.ID, "operator", 5)
	if err != nil || restored.RequestedAt.Before(plan.RequestedAt) || restored.HintID != 0 || len(restored.Items) == 0 {
		t.Fatalf("valid scope did not rebuild revoked pending plan: %+v err=%v", restored, err)
	}
}

func TestRequestReassessmentKeepsOmittedNewAssetSelectablePG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment omitted new asset", "omitted new assets remain selectable", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := "reassess-omit-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")) + ".test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", root, "test scope"); err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, 0, 3)
	for _, path := range []string{"/auth/login", "/health", "/about"} {
		id, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://api." + root + path, Method: "GET", TaskID: task.ID})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if _, err := d.Exec(`UPDATE assets SET created_at=now() WHERE id = ANY($1::bigint[])`, ids); err != nil {
		t.Fatal(err)
	}
	first, err := as.RequestReassessment(task.ID, "operator", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != 1 || len(first.OmittedNewAssetIDs) == 0 {
		t.Fatalf("first plan items=%d omittedNew=%v, want one selected and omitted new assets recorded", len(first.Items), first.OmittedNewAssetIDs)
	}
	// The pending plan is reused atomically rather than rebuilt after baseline advance.
	second, err := as.RequestReassessment(task.ID, "operator", 10)
	if err != nil {
		t.Fatal(err)
	}
	if !second.RequestedAt.Equal(first.RequestedAt) || len(second.Items) != len(first.Items) {
		t.Fatalf("pending plan was replaced: first=%+v second=%+v", first, second)
	}
	// Deliver the first plan, then a new request selects the previously omitted new assets.
	anchors := make([]int64, 0, len(second.Items))
	for _, item := range second.Items {
		anchors = append(anchors, item.AssetID)
	}
	if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED omit test", anchors, "Reassess selected targets", second.RequestedAt); err != nil {
		t.Fatal(err)
	}
	third, err := as.RequestReassessment(task.ID, "operator", 10)
	if err != nil {
		t.Fatal(err)
	}
	foundOmitted := false
	for _, id := range first.OmittedNewAssetIDs {
		for _, item := range third.Items {
			if item.AssetID == id && item.New {
				foundOmitted = true
			}
		}
	}
	if !foundOmitted {
		t.Fatalf("previously omitted new assets were not selectable after baseline advanced: first=%+v third=%+v", first, third)
	}
}

func TestRequestReassessmentCarriedNewAssetReopensCellsPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment carried new cell", "omitted new endpoint cells reopen after baseline advance", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "web_api",
	})
	if err != nil {
		t.Fatal(err)
	}
	root := "reassess-carry-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")) + ".test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", root, "test scope"); err != nil {
		t.Fatal(err)
	}
	host := "api." + root
	loginSurface := "https://" + host + "/auth/login"
	healthSurface := "https://" + host + "/health"
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: loginSurface, Method: "GET", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	healthID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: healthSurface, Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE coverage_frontier SET state='verified_clean' WHERE task_id=$1 AND surface=$2`, task.ID, healthSurface); err != nil {
		t.Fatal(err)
	}
	first, err := as.RequestReassessment(task.ID, "operator", 1)
	if err != nil {
		t.Fatal(err)
	}
	omitted := false
	for _, id := range first.OmittedNewAssetIDs {
		if id == healthID {
			omitted = true
		}
	}
	if !omitted {
		t.Fatalf("first plan did not record health asset %d as omitted: %+v", healthID, first)
	}
	anchors := make([]int64, 0, len(first.Items))
	for _, item := range first.Items {
		if item.AssetID > 0 {
			anchors = append(anchors, item.AssetID)
		}
	}
	if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED carried test", anchors, "Reassess selected targets", first.RequestedAt); err != nil {
		t.Fatal(err)
	}
	second, err := as.RequestReassessment(task.ID, "operator", 10)
	if err != nil {
		t.Fatal(err)
	}
	foundCell := false
	for _, item := range second.Items {
		if item.Action == ReassessmentReopenCell && item.Surface == healthSurface && item.AssetID == healthID && item.New {
			foundCell = true
		}
	}
	if !foundCell {
		t.Fatalf("carried new asset cells did not reopen: first=%+v second=%+v", first, second)
	}
	var reopened int
	if err := d.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1 AND surface=$2 AND state='untested'`, task.ID, healthSurface).Scan(&reopened); err != nil {
		t.Fatal(err)
	}
	if reopened == 0 {
		t.Fatalf("no carried new cell was reopened for %s", healthSurface)
	}
}

func TestLatestReassessmentPlanCorruptJSONReturnsErrorPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment corrupt plan", "corrupt settings must not look empty", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	key := reassessmentPlanKey(task.ID)
	if _, err := d.Exec(`INSERT INTO settings(key,value) VALUES($1,'{not-json') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key) })
	if plan, err := d.Assets().LatestReassessmentPlan(task.ID); err == nil || plan != nil {
		t.Fatalf("corrupt plan returned plan=%+v err=%v, want decode error", plan, err)
	}
}

func TestTaskDeletionRemovesReassessmentPlanPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	planRows := func(taskID int64) int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT COUNT(*) FROM settings WHERE key=$1`, reassessmentPlanKey(taskID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	planRaw := func(taskID int64) string {
		t.Helper()
		var raw string
		if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, reassessmentPlanKey(taskID)).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	cleanupPlan := func(taskID int64) {
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, reassessmentPlanKey(taskID))
	}

	// Active task: full deletion must remove the saved plan and its reason.
	active, err := d.CreateTaskWithOptions("reassessment active delete", "remove plan on delete", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupPlan(active.ID)
		_ = d.DeleteTask(active.ID)
	})
	const activeReason = "operator active cleanup"
	if _, err := d.Assets().RequestReassessment(active.ID, activeReason, 5); err != nil {
		t.Fatal(err)
	}
	if got := planRows(active.ID); got != 1 {
		t.Fatalf("active task plan rows = %d, want 1", got)
	}
	if raw := planRaw(active.ID); !strings.Contains(raw, activeReason) {
		t.Fatalf("active task plan missing reason %q: %s", activeReason, raw)
	}
	if err := d.DeleteTask(active.ID); err != nil {
		t.Fatal(err)
	}
	if got := planRows(active.ID); got != 0 {
		t.Fatalf("active task left %d reassessment plan row(s) after deletion", got)
	}

	// Archived task: deleting the cold stub must remove the plan too.
	archived, err := d.CreateTaskWithOptions("reassessment archived delete", "remove plan on archive stub delete", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupPlan(archived.ID)
		_ = d.DeleteTask(archived.ID)
	})
	const archivedReason = "operator archived cleanup"
	if _, err := d.Assets().RequestReassessment(archived.ID, archivedReason, 5); err != nil {
		t.Fatal(err)
	}
	if got := planRows(archived.ID); got != 1 {
		t.Fatalf("archived task plan rows before archive = %d, want 1", got)
	}
	archiveID, _, _ := archiveTargetTask(t, d, archived.ID)
	if got := planRows(archived.ID); got != 1 {
		t.Fatalf("plan rows after archive = %d, want 1 before stub deletion", got)
	}
	if _, err := d.QueueTaskArchiveDelete(archiveID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archiveID, Deleting); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTaskArchiveStub(archiveID); err != nil {
		t.Fatal(err)
	}
	if got := planRows(archived.ID); got != 0 {
		t.Fatalf("archived task left %d reassessment plan row(s) after stub deletion", got)
	}
}
