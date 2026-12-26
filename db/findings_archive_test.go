package db

import (
	"strconv"
	"strings"
	"testing"
)

func TestFindingFilterArchivedWhere(t *testing.T) {
	active, args := FindingFilter{}.where()
	if len(args) != 0 {
		t.Fatalf("active filter unexpected args: %v", args)
	}
	if !strings.Contains(active, "f.archived_at IS NULL") || strings.Contains(active, "f.archived_at IS NOT NULL") {
		t.Fatalf("active filter where = %q", active)
	}
	archived, args := FindingFilter{ArchivedOnly: true}.where()
	if len(args) != 0 {
		t.Fatalf("archived filter unexpected args: %v", args)
	}
	if !strings.Contains(archived, "f.archived_at IS NOT NULL") {
		t.Fatalf("archived filter where = %q", archived)
	}
	all, args := FindingFilter{IncludeArchived: true}.where()
	if len(args) != 0 {
		t.Fatalf("all filter unexpected args: %v", args)
	}
	if strings.Contains(all, "f.archived_at") {
		t.Fatalf("all filter where = %q", all)
	}
}

func TestFindingArchiveLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("finding archive test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "keep me"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "XSS", "archived finding", "high", "summary", "evidence body", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(fid)

	taskFilter := FindingFilter{TaskID: strconv.FormatInt(tk.ID, 10)}
	archivedFilter := FindingFilter{TaskID: strconv.FormatInt(tk.ID, 10), ArchivedOnly: true}

	items, total, err := d.ListFindingsPage(taskFilter, 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(items) != 1 || items[0].Archived {
		t.Fatalf("active list before archive: total=%d items=%+v", total, items)
	}

	found, err := d.SetFindingArchived(fid, true)
	if err != nil || !found {
		t.Fatalf("SetFindingArchived(fid, true) = %v, %v; want true, nil", found, err)
	}
	// Archiving is idempotent.
	if found, err := d.SetFindingArchived(fid, true); err != nil || !found {
		t.Fatalf("SetFindingArchived(fid, true) again = %v, %v; want true, nil", found, err)
	}

	stored, err := d.GetFinding(fid)
	if err != nil || stored == nil || !stored.Archived {
		t.Fatalf("GetFinding after archive: %+v, %v", stored, err)
	}
	if stored.Summary != "summary" || stored.Evidence != "evidence body" {
		t.Fatalf("archive changed finding content: %+v", stored)
	}
	var nodeCount int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&nodeCount); err != nil {
		t.Fatal(err)
	}
	if nodeCount != 1 {
		t.Fatalf("archive removed exploration node: count=%d", nodeCount)
	}

	if _, total, err := d.ListFindingsPage(taskFilter, 1, 20); err != nil || total != 0 {
		t.Fatalf("default list after archive: total=%d err=%v", total, err)
	}
	items, total, err = d.ListFindingsPage(archivedFilter, 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(items) != 1 || !items[0].Archived {
		t.Fatalf("archived list after archive: total=%d items=%+v", total, items)
	}

	exported, err := d.ListFindingsForExport(taskFilter, nil)
	if err != nil || len(exported) != 0 {
		t.Fatalf("default export after archive: %d rows, err=%v", len(exported), err)
	}
	exported, err = d.ListFindingsForExport(archivedFilter, nil)
	if err != nil || len(exported) != 1 || !exported[0].Archived {
		t.Fatalf("archived export after archive: %+v, err=%v", exported, err)
	}
	exported, err = d.ListFindingsForExport(FindingFilter{}, []int64{fid})
	if err != nil || len(exported) != 1 {
		t.Fatalf("selected export should keep explicit archived ids: %+v, err=%v", exported, err)
	}

	const missing = int64(9223372036854775807)
	if found, err := d.SetFindingArchived(missing, true); err != nil || found {
		t.Fatalf("SetFindingArchived(missing, true) = %v, %v; want false, nil", found, err)
	}
	if found, err := d.SetFindingArchived(missing, false); err != nil || found {
		t.Fatalf("SetFindingArchived(missing, false) = %v, %v; want false, nil", found, err)
	}

	if found, err := d.SetFindingArchived(fid, false); err != nil || !found {
		t.Fatalf("SetFindingArchived(fid, false) = %v, %v; want true, nil", found, err)
	}
	stored, err = d.GetFinding(fid)
	if err != nil || stored == nil || stored.Archived {
		t.Fatalf("GetFinding after restore: %+v, %v", stored, err)
	}
	items, total, err = d.ListFindingsPage(taskFilter, 1, 20)
	if err != nil || total != 1 || len(items) != 1 || items[0].Archived {
		t.Fatalf("active list after restore: total=%d items=%+v err=%v", total, items, err)
	}
	if _, total, err := d.ListFindingsPage(archivedFilter, 1, 20); err != nil || total != 0 {
		t.Fatalf("archived list after restore: total=%d err=%v", total, err)
	}
}
