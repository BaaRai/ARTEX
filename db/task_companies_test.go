package db

import (
	"context"
	"testing"
)

// The operator path for company scope (#1679): attach, approve, remove, and no
// duplicate rows when the same company is attached twice.
func TestTaskCompanyLinksAreIdempotentAndRemovable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	companyID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Lifecycle Test Co", "", nil, "company link test", true)
	if err != nil {
		t.Skipf("company creation is not available in this test database: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Companies().DeleteCompanyWithAssets(companyID, false) })
	task, err := d.CreateTaskWithContext(context.Background(), "company scope", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	created, err := d.LinkTaskCompany(task.ID, companyID, true)
	if err != nil || !created {
		t.Fatalf("first attach: created=%v err=%v", created, err)
	}
	again, err := d.LinkTaskCompany(task.ID, companyID, true)
	if err != nil {
		t.Fatal(err)
	}
	if again {
		t.Fatal("attaching the same company twice must not create a second row")
	}
	links, err := d.ListTaskCompanyLinks(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || links[0].CompanyID != companyID || !links[0].Approved {
		t.Fatalf("expected one approved link, got %+v", links)
	}
	if links[0].Name != "Lifecycle Test Co" {
		t.Fatalf("link must carry the company name: %+v", links[0])
	}

	if changed, err := d.SetTaskCompanyApproval(task.ID, companyID, false); err != nil || !changed {
		t.Fatalf("withdrawing approval: changed=%v err=%v", changed, err)
	}
	if changed, err := d.SetTaskCompanyApproval(task.ID, companyID, false); err != nil || changed {
		t.Fatalf("a repeated approval change must report no change: changed=%v err=%v", changed, err)
	}
	links, err = d.ListTaskCompanyLinks(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if links[0].Approved {
		t.Fatal("the link is still approved after it was withdrawn")
	}

	if _, err := d.LinkTaskCompany(task.ID, 999999999, true); err == nil {
		t.Fatal("attaching a company that does not exist must fail")
	}
	deleted, err := d.UnlinkTaskCompany(task.ID, companyID)
	if err != nil || !deleted {
		t.Fatalf("remove: deleted=%v err=%v", deleted, err)
	}
	if deleted, err := d.UnlinkTaskCompany(task.ID, companyID); err != nil || deleted {
		t.Fatalf("removing a link that is gone must report nothing deleted: deleted=%v err=%v", deleted, err)
	}
}
