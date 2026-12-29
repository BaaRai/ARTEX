package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"
)

func TestReassessmentCompanyScopeApprovalAndPendingRetryPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	approved, _, _, _, _, err := d.Companies().CreateCompanyWithScope("reassessment-approved-"+suffix, "", []ScopeInput{{Kind: "domain", Value: "approved.example.test"}}, "operator", true)
	if err != nil {
		t.Fatal(err)
	}
	unapproved, _, _, _, _, err := d.Companies().CreateCompanyWithScope("reassessment-unapproved-"+suffix, "", []ScopeInput{{Kind: "domain", Value: "unapproved.example.test"}}, "agent", false)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("reassessment company scope", "approved and unapproved company links", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	for _, companyID := range []int64{approved, unapproved} {
		if _, err := as.AddOperatorScope(task.ID, "company", strconv.FormatInt(companyID, 10), "test company"); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := as.RequestReassessment(task.ID, "operator", 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range plan.Items {
		if item.Surface == "unapproved.example.test" {
			t.Fatalf("unapproved company scope admitted: %+v", item)
		}
	}

	// An approved company may prove an asset-backed plan item. Removing its
	// approved domain row must also revoke an otherwise ID-less surface.
	if len(plan.Items) != 0 {
		if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED company", nil, "", plan.RequestedAt); err != nil {
			t.Fatal(err)
		}
	}
	assetless := ReassessmentPlan{TaskID: task.ID, RequestedAt: time.Now().UTC(), Items: []ReassessmentItem{{Surface: "https://approved.example.test/admin", Action: ReassessmentReopenCell}}}
	raw, err := json.Marshal(assetless)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE settings SET value=$1 WHERE key=$2`, string(raw), reassessmentPlanKey(task.ID)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED asset-less company", nil, "", assetless.RequestedAt); err != nil {
		t.Fatalf("approved company domain did not admit asset-less surface: %v", err)
	}
	if _, err := d.Exec(`UPDATE company_scope SET approved_by_operator=false WHERE company_id=$1`, approved); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED revoked company", nil, "", assetless.RequestedAt); !errors.Is(err, ErrReassessmentInvalid) {
		t.Fatalf("revoked company domain admitted asset-less surface: %v", err)
	}
	if _, err := d.Exec(`UPDATE task_scope SET approved_by_operator=false WHERE task_id=$1 AND kind='company' AND company_id=$2`, task.ID, approved); err != nil {
		t.Fatal(err)
	}
	assetless.HintID = 0
	raw, err = json.Marshal(assetless)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE settings SET value=$1 WHERE key=$2`, string(raw), reassessmentPlanKey(task.ID)); err != nil {
		t.Fatal(err)
	}
	if got, err := as.RequestReassessment(task.ID, "operator", 5); !errors.Is(err, ErrReassessmentInvalid) {
		t.Fatalf("revoked company domain reused a pending plan: %+v err=%v", got, err)
	}
	if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED revoked asset-less company", nil, "", assetless.RequestedAt); !errors.Is(err, ErrReassessmentInvalid) {
		t.Fatalf("revoked company domain delivered a hint: %v", err)
	}
	if _, err := d.Exec(`UPDATE company_scope SET approved_by_operator=true WHERE company_id=$1`, approved); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_scope SET approved_by_operator=true WHERE task_id=$1 AND kind='company' AND company_id=$2`, task.ID, approved); err != nil {
		t.Fatal(err)
	}
	delivered, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED restored company", nil, "", assetless.RequestedAt)
	if err != nil || delivered.HintID == 0 {
		t.Fatalf("restored company domain did not deliver: %+v err=%v", delivered, err)
	}
	assetBacked := ReassessmentPlan{TaskID: task.ID, RequestedAt: time.Now().UTC(), Items: []ReassessmentItem{{AssetID: 1, Surface: "https://approved.example.test/admin", Action: ReassessmentTargetAsset}}}
	if len(plan.Items) > 0 {
		assetBacked.Items[0].AssetID = plan.Items[0].AssetID
	} else {
		t.Skip("company did not provide an asset-backed item for task-link revocation")
	}
	raw, err = json.Marshal(assetBacked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE settings SET value=$1 WHERE key=$2`, string(raw), reassessmentPlanKey(task.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := as.RequestReassessment(task.ID, "operator", 5); !errors.Is(err, ErrReassessmentInvalid) {
		t.Fatalf("revoked task company link reused an asset-backed plan: %v", err)
	}
	if _, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED revoked company link", nil, "", assetBacked.RequestedAt); !errors.Is(err, ErrReassessmentInvalid) {
		t.Fatalf("revoked task company link delivered an asset-backed plan: %v", err)
	}
}

func TestReassessmentScopeKindsPendingRetryPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("reassessment ICP scope", "ICP-backed assets survive pending delivery", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	icp := fmt.Sprintf("reassessment-icp-%d", time.Now().UnixNano())
	if _, err := as.AddOperatorScope(task.ID, "icp", icp, "ICP test scope"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: fmt.Sprintf("https://icp-%d.example.test/auth/login", time.Now().UnixNano()), Method: "POST", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	var assetID int64
	if err := d.QueryRow(`SELECT id FROM assets WHERE domain LIKE 'icp-%.example.test' ORDER BY id DESC LIMIT 1`).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET icp=$1 WHERE id=$2`, icp, assetID); err != nil {
		t.Fatal(err)
	}
	plan, err := as.RequestReassessment(task.ID, "operator", 5)
	if err != nil || len(plan.Items) == 0 {
		t.Fatalf("ICP plan = %+v err=%v", plan, err)
	}
	if _, err := as.RequestReassessment(task.ID, "retry", 5); err != nil {
		t.Fatalf("ICP pending request rejected: %v", err)
	}
	delivered, _, _, err := as.DeliverReassessmentHint(task.ID, "REASSESSMENT REQUESTED ICP", nil, "", plan.RequestedAt)
	if err != nil || delivered.HintID == 0 {
		t.Fatalf("ICP pending delivery = %+v err=%v", delivered, err)
	}

	// An asset-less surface under an ICP/keyword-only scope must fail closed,
	// even if its URL contains the keyword; an arbitrary string is not ICP proof.
	keywordTask, err := d.CreateTaskWithOptions("reassessment keyword scope", "keyword cannot authorize a URL substring", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(keywordTask.ID) })
	if _, err := as.AddOperatorScope(keywordTask.ID, "keyword", "acme", "keyword test scope"); err != nil {
		t.Fatal(err)
	}
	assetless := ReassessmentPlan{TaskID: keywordTask.ID, RequestedAt: time.Now().UTC(), Items: []ReassessmentItem{{Surface: "https://unrelated.example/acme/admin", Action: ReassessmentReopenCell}}}
	raw, err := json.Marshal(assetless)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(insertSettings+"($1,$2)"+updateSettings, reassessmentPlanKey(keywordTask.ID), string(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := as.RequestReassessment(keywordTask.ID, "operator", 5); !errors.Is(err, ErrReassessmentInvalid) {
		t.Fatalf("keyword URL substring admitted asset-less pending plan: %v", err)
	}
}

func TestReassessmentScopeMatcherExactAndFailClosed(t *testing.T) {
	m := &reassessmentScopeMatcher{hasScopeRows: true, domains: []string{"root.example"}, exactHosts: []string{"sub.example"}}
	if m.allowsSurface("https://unrelated.example/acme/admin") {
		t.Fatal("keyword matched an unrelated URL path")
	}
	if !m.allowsSurface("https://sub.example/admin") || m.allowsSurface("https://deep.sub.example/admin") {
		t.Fatal("subdomain scope did not behave as an exact host")
	}
	if !m.allowsSurface("https://deep.root.example/admin") {
		t.Fatal("root_domain scope did not include its descendants")
	}
	if m.allowsSurface("https://company.example/admin") {
		t.Fatal("company domain was admitted without approved company scope")
	}
}
