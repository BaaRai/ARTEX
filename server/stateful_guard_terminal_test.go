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

// TestServerForgetsEndedTaskBaselines covers the server-first cleanup path: a
// task whose persisted row is terminal while memory is not reaches
// Server.cleanupMirroredStopLocked, which never passed through the sandbox
// release hook, so the baselines have to be dropped here as well.
func TestServerForgetsEndedTaskBaselines(t *testing.T) {
	e := &Engine{}
	sg := e.statefulGuardForTask(nil)
	if sg == nil {
		t.Skip("the stateful target guard is disabled")
	}
	sg.RecordBaseline("task-ended", "finished.example")
	sg.RecordBaseline("task-running", "running.example")
	s := &Server{engine: e}
	s.forgetEndedTaskBaselines(&Task{ID: "task-ended"})
	if sg.HasBaseline("task-ended", "finished.example") {
		t.Fatal("the ended task kept its baseline")
	}
	if !sg.HasBaseline("task-running", "running.example") {
		t.Fatal("a running task lost its baseline")
	}
}
