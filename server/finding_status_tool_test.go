package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func setFindingStatusCall(t *testing.T, tool actool.CoreTool, ctx context.Context, in any, wantError bool) string {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	r, err := tool.Call(ctx, raw, nil)
	if err != nil || r.IsError != wantError {
		t.Fatalf("set_finding_status: error=%v result=%s", err, r.Flatten())
	}
	return r.Flatten()
}

func TestSetFindingStatusToolValidationAndSchema(t *testing.T) {
	s := &Server{m: &Manager{}}
	tool := s.toolSetFindingStatus()
	if tool.Name() != "set_finding_status" {
		t.Fatalf("tool name = %q", tool.Name())
	}
	schemaRaw, err := json.Marshal(tool.InputSchema())
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(schemaRaw, &schema); err != nil {
		t.Fatal(err)
	}
	required := map[string]bool{}
	for _, name := range schema.Required {
		required[name] = true
	}
	if !required["finding_ids"] || !required["status"] {
		t.Fatalf("schema missing required fields: %s", schemaRaw)
	}
	var statusProp struct {
		Type string   `json:"type"`
		Enum []string `json:"enum"`
	}
	if err := json.Unmarshal(schema.Properties["status"], &statusProp); err != nil {
		t.Fatal(err)
	}
	if statusProp.Type != "string" || len(statusProp.Enum) != 9 {
		t.Fatalf("unexpected status schema: %s", schema.Properties["status"])
	}
	for _, want := range []string{db.FindingPending, db.FindingConfirmed, db.FindingRiskAccepted} {
		found := false
		for _, got := range statusProp.Enum {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("status enum missing %q: %v", want, statusProp.Enum)
		}
	}
	registered := false
	for _, candidate := range s.orchestrationTools() {
		if candidate.Name() == "set_finding_status" {
			registered = true
		}
	}
	if !registered {
		t.Fatal("set_finding_status not registered in orchestrationTools")
	}

	tooMany := make([]int, maxBulkFindingStatus+1)
	for i := range tooMany {
		tooMany[i] = i + 1
	}
	cases := []struct {
		name string
		raw  string
	}{
		{"invalid json", `{`},
		{"missing ids", `{"status":"confirmed"}`},
		{"empty ids", `{"finding_ids":[],"status":"confirmed"}`},
		{"wrong ids type", `{"finding_ids":"1","status":"confirmed"}`},
		{"non-positive id", `{"finding_ids":[1,0],"status":"confirmed"}`},
		{"negative id", `{"finding_ids":[-3],"status":"confirmed"}`},
		{"non-numeric id", `{"finding_ids":["abc"],"status":"confirmed"}`},
		{"unknown status", `{"finding_ids":[1],"status":"nope"}`},
		{"missing status", `{"finding_ids":[1]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := tool.Call(context.Background(), json.RawMessage(tc.raw), nil)
			if err == nil && !r.IsError {
				t.Fatalf("expected tool error, got %s", r.Flatten())
			}
		})
	}
	raw, _ := json.Marshal(map[string]any{"finding_ids": tooMany, "status": "confirmed"})
	if r, err := tool.Call(context.Background(), raw, nil); err == nil && !r.IsError {
		t.Fatalf("expected error above cap, got %s", r.Flatten())
	}
}

func TestSetFindingStatusToolParsesIDs(t *testing.T) {
	ids, err := parseSetFindingStatusIDs(json.RawMessage(`[3,"2",3,5,"2"]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 3 || ids[0] != 3 || ids[1] != 2 || ids[2] != 5 {
		t.Fatalf("got %v, want [3 2 5]", ids)
	}
	if _, err := parseSetFindingStatusIDs(json.RawMessage(`null`)); err == nil {
		t.Fatal("null should be rejected")
	}
}

func TestSetFindingStatusToolUpdatesAndOwnership(t *testing.T) {
	s, initial, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	tool := s.toolSetFindingStatus()
	stored, err := pg.GetFinding(initial.FindingID)
	if err != nil || stored == nil || stored.TaskID == nil {
		t.Fatalf("fixture finding: %v %+v", err, stored)
	}
	ownerTaskID := *stored.TaskID

	// Manual chat/orchestrator calls have no task context and may change any finding.
	out := setFindingStatusCall(t, tool, context.Background(), map[string]any{
		"finding_ids": []int64{initial.FindingID, 999999999},
		"status":      db.FindingRiskAccepted,
	}, false)
	var summary struct {
		Status     string                        `json:"status"`
		Updated    int                           `json:"updated"`
		Unchanged  int                           `json:"unchanged"`
		Missing    int                           `json:"missing"`
		MissingIDs []int64                       `json:"missing_ids"`
		Results    []db.FindingStatusBatchResult `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("bad result json %q: %v", out, err)
	}
	if summary.Status != db.FindingRiskAccepted || summary.Updated != 1 || summary.Unchanged != 0 || summary.Missing != 1 || len(summary.MissingIDs) != 1 || summary.MissingIDs[0] != 999999999 || len(summary.Results) != 2 {
		t.Fatalf("unexpected summary: %s", out)
	}
	stored, _ = pg.GetFinding(initial.FindingID)
	if stored == nil || stored.Status != db.FindingRiskAccepted {
		t.Fatalf("status not updated: %+v", stored)
	}

	// Setting the same status is a no-op with no notification.
	out = setFindingStatusCall(t, tool, context.Background(), map[string]any{
		"finding_ids": []int64{initial.FindingID},
		"status":      db.FindingRiskAccepted,
	}, false)
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Updated != 0 || summary.Unchanged != 1 || summary.Results[0].Changed || summary.Results[0].Notified {
		t.Fatalf("same-status call should be a no-op: %s", out)
	}

	// The owning task may change its finding.
	ownerCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: ownerTaskID})
	setFindingStatusCall(t, tool, ownerCtx, map[string]any{
		"finding_ids": []int64{initial.FindingID},
		"status":      db.FindingConfirmed,
	}, false)
	stored, _ = pg.GetFinding(initial.FindingID)
	if stored == nil || stored.Status != db.FindingConfirmed {
		t.Fatalf("owner could not update status: %+v", stored)
	}

	// A foreign task cannot change another task's finding.
	foreign, err := s.m.CreateTask("foreign status scope", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	foreignID, _ := strconv.ParseInt(foreign.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.DeleteFindingsByTask(foreignID)
		_ = pg.DeleteTask(foreignID)
	})
	foreignCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: foreignID})
	out = setFindingStatusCall(t, tool, foreignCtx, map[string]any{
		"finding_ids": []int64{initial.FindingID},
		"status":      db.FindingIgnored,
	}, true)
	if !strings.Contains(out, "belongs to another task") {
		t.Fatalf("foreign refusal message: %q", out)
	}
	stored, _ = pg.GetFinding(initial.FindingID)
	if stored == nil || stored.Status != db.FindingConfirmed {
		t.Fatalf("foreign task changed status: %+v", stored)
	}

	// A task that inherited the finding sees it read-only.
	child, err := s.m.CreateTaskWithOptions("inherited status scope", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{ownerTaskID}})
	if err != nil {
		t.Fatal(err)
	}
	childID, _ := strconv.ParseInt(child.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.DeleteFindingsByTask(childID)
		_ = pg.DeleteTask(childID)
	})
	childCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: childID})
	out = setFindingStatusCall(t, tool, childCtx, map[string]any{
		"finding_ids": []int64{initial.FindingID},
		"status":      db.FindingIgnored,
	}, true)
	if !strings.Contains(out, "read-only") {
		t.Fatalf("inherited refusal message: %q", out)
	}

	// Triggered chat runs carry their source task; same ownership rule applies.
	triggeredOwn := agent.WithSourceTasks(context.Background(), []int64{ownerTaskID})
	setFindingStatusCall(t, tool, triggeredOwn, map[string]any{
		"finding_ids": []int64{initial.FindingID},
		"status":      db.FindingFixed,
	}, false)
	stored, _ = pg.GetFinding(initial.FindingID)
	if stored == nil || stored.Status != db.FindingFixed {
		t.Fatalf("triggered owner could not update status: %+v", stored)
	}
	triggeredForeign := agent.WithSourceTasks(context.Background(), []int64{foreignID})
	out = setFindingStatusCall(t, tool, triggeredForeign, map[string]any{
		"finding_ids": []int64{initial.FindingID},
		"status":      db.FindingIgnored,
	}, true)
	if !strings.Contains(out, "belongs to another task") {
		t.Fatalf("triggered foreign refusal message: %q", out)
	}
	stored, _ = pg.GetFinding(initial.FindingID)
	if stored == nil || stored.Status != db.FindingFixed {
		t.Fatalf("triggered foreign task changed status: %+v", stored)
	}
}
