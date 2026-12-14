package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// The operator assessment (F9) must reach the request the planner actually
// sends: Brief() calls its constraints binding, so it cannot stay in the DB.
func TestPlannerAssessmentBlockReachesSystemPrompt(t *testing.T) {
	t.Setenv("ARTEX_SANDBOX", "off")
	d := testDB(t)
	defer d.Close()
	goal := "Check the operator-authorized endpoint."
	task, err := d.CreateTask("Assessment injection fixture", goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := d.Exploration(task.ExplorationID)
	brief := db.Assessment{RiskAreas: "core payment path"}.Brief()

	var systems []string
	provider := &progressProbeProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		systems = append(systems, strings.Join(req.System, "\n\n"))
		return progressText("No tools executed in this request-assembly fixture."), "end_turn", nil
	}}
	planner := NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 2)
	planner.SetNonStreaming(func() bool { return true })
	planner.SetAssessmentBlock(brief)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, goal, nil, nil, nil); err != nil && !isEmptyPlanningRound(err) {
		t.Fatal(err)
	}
	if len(systems) == 0 {
		t.Fatal("no assembled model request observed")
	}
	if !strings.Contains(systems[0], brief) {
		t.Fatalf("assessment brief missing from the planner system prompt:\n%s", systems[0])
	}
}
