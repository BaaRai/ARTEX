package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIntentWorkspacePathReferences(t *testing.T) {
	for _, s := range []string{
		"/workspace/main", "Open `/workspace/main/notes.md`",
		"Check (/workspace/i42).", "Notes in /workspace/i12.",
		"path=/workspace/i2/report.txt", "Read:\n/workspace/main",
	} {
		if !privateIntentWorkspace.MatchString(s) {
			t.Errorf("missed private directory in %q", s)
		}
	}
	for _, s := range []string{
		"Read ../shared/notes.md", "Read reports/summary.txt", "/workspace/main.go",
		"/workspace/maintenance", "/workspace/i4200notes", "/workspace/i42.bak",
		"Read https://example.invalid/workspace/main/index", "/other/workspace/main",
	} {
		if privateIntentWorkspace.MatchString(s) {
			t.Errorf("unexpected private directory in %q", s)
		}
	}
}

func TestAddIntentRejectsPrivateWorkspace(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("workspace path checks", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tool := NewToolSet(d.Exploration(task.ExplorationID), "planner").addIntent()

	single := callGuardTool(t, tool, `{"summary":"Read /workspace/main/notes.md"}`)
	if !single.IsError || !strings.Contains(single.Flatten(), "private workspace") {
		t.Fatalf("private path returned %s", single.Flatten())
	}
	result := callGuardTool(t, tool, `{"intents":[{"summary":"Review ./local.md"},{"summary":"Read /workspace/i42/note.txt"},{"summary":"Read ../shared/notes.md"}]}`)
	var batch struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &batch); err != nil {
		t.Fatal(result.Flatten())
	}
	if len(batch.IDs) != 3 || batch.IDs[0] <= 0 || batch.IDs[1] != 0 || batch.IDs[2] <= 0 ||
		len(batch.Errors) != 1 || !strings.Contains(batch.Errors["1"], "private workspace") {
		t.Fatalf("unexpected batch result %s", result.Flatten())
	}
}

func TestPlannerPrivateWorkspaceNotice(t *testing.T) {
	for _, compact := range []bool{false, true} {
		prompt := plannerSystemWithMode("fixture", t.TempDir(), "/workspace/main", compact)
		if !strings.Contains(prompt, "/workspace/main directory is private") || !strings.Contains(prompt, "another worker's /workspace/i<N>") {
			t.Errorf("private workspace notice missing (compact=%t)", compact)
		}
	}
}
