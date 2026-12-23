package db

import "testing"

// Archived tasks that only have findings in cold archives must still appear in
// the findings page task filter, next to live tasks, without duplicates.
func TestMergeArchivedFindingTaskOptions(t *testing.T) {
	live := []FindingTaskOption{
		{ID: 2, Name: "live", Description: "live task", Count: 1},
		{ID: 3, Description: "deleted live task", Count: 2},
	}
	archived := []FindingTaskOption{
		{ID: 9, Name: "cold", Description: "archived task", Count: 4},
		{ID: 2, Name: "dup", Description: "must not be added again", Count: 7},
		{ID: 10, Name: "empty", Description: "no archived findings", Count: 0},
	}
	got := mergeArchivedFindingTaskOptions(live, archived)
	want := []FindingTaskOption{
		{ID: 2, Name: "live", Description: "live task", Count: 1},
		{ID: 3, Description: "deleted live task", Count: 2},
		{ID: 9, Name: "cold", Description: "archived task", Count: 4},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d options (%+v), want %d (%+v)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("option %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
