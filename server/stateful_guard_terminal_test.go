package server

import "testing"

// TestTerminalHookDropsTheFinishedTasksBaselines: a task that has ended keeps no
// baselines, and the terminal hook drops them in every sandbox mode, not only
// under required sandbox where the sandbox release below it runs.
func TestTerminalHookDropsTheFinishedTasksBaselines(t *testing.T) {
	e := &Engine{}
	sg := e.statefulGuardForTask(nil)
	if sg == nil {
		t.Skip("the stateful target guard is disabled")
	}
	sg.RecordBaseline("task-1", "finished.example")
	sg.RecordBaseline("task-2", "running.example")
	s := &Server{engine: e}
	s.releaseFinishedTaskSandbox("task-1")
	if sg.HasBaseline("task-1", "finished.example") {
		t.Fatal("the terminal hook kept the baseline of a task that has ended")
	}
	if !sg.HasBaseline("task-2", "running.example") {
		t.Fatal("the terminal hook dropped the baseline of a task that is still running")
	}
}
