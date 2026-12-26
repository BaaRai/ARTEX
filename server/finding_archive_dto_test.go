package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingDTOsForOwnerSkipsArchivedFindings(t *testing.T) {
	active := &db.Node{ID: 10, Payload: []byte(`{"summary":"active finding"}`)}
	archived := &db.Node{ID: 11, Payload: []byte(`{"summary":"archived finding"}`)}
	meta := map[int64]db.FindingMeta{
		10: {ID: 100, Status: "pending"},
		11: {ID: 101, Status: "pending", Archived: true},
	}
	got := findingDTOsForOwner("7", "task", []*db.Node{active, archived}, meta, nil)
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(got), got)
	}
	if got[0].ID != "10" || got[0].FindingID != "100" {
		t.Fatalf("unexpected finding DTO: %+v", got[0])
	}
}
