package server

import (
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The compaction window follows the ACTIVE profile, not the smallest member of
// the chain (I2): a small fallback must not force premature compaction on a
// large-window active profile.
func TestCompactionWindowFollowsActiveProfile(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	if _, _, _, bound := s.agentBindingProvider("planner"); bound {
		t.Skip("planner has an explicit profile binding in this test DB")
	}
	small, err := pg.SaveProfile(&db.LLMProfile{Name: "zz-compact-small", Format: "openai", Model: "m", APIKey: "k", ContextWindowK: 32})
	if err != nil {
		t.Fatal(err)
	}
	big, err := pg.SaveProfile(&db.LLMProfile{Name: "zz-compact-big", Format: "openai", Model: "m", APIKey: "k", ContextWindowK: 200})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteProfile(small)
		_ = pg.DeleteProfile(big)
	})
	task, err := pg.CreateTaskWithOptions("compaction window", "goal", db.TaskCreateOptions{
		// The active head is the big window; the small one is only a fallback.
		LLMProfileIDs: []int64{big, small},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	rt := &taskLLMRuntime{s: s, taskID: strconv.FormatInt(task.ID, 10), agentKey: "planner"}
	if got := rt.CompactionWindow(); got != 200000 {
		t.Fatalf("CompactionWindow = %d, want the active profile's 200000 (not the chain minimum 32000)", got)
	}
}
