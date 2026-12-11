package server

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// A finished task keeps no worker. In required mode the runner removes a
// task's worker container, egress proxy and internal network only on Delete,
// and before this the panel called Delete only for task deletion and
// archiving, so every task that ended (done, failed, timeout) left its worker
// and network running until the task was deleted, across panel and runner
// restarts (the runner adopts them again on startup).
//
// The workspace (/app/data/tasks/<id>) stays on disk: Delete never touches it.
// A later command for the task (operator chat, a revive) gets a new worker
// from the runner on demand, as the first command of a task does.
var (
	// finishedSandboxQuietWait bounds how long the release waits for the
	// task's in-flight operations and main-agent run to end. The terminal
	// transition itself usually happens inside such an operation.
	finishedSandboxQuietWait = 10 * time.Minute
	// finishedSandboxDeleteTimeout bounds one runner Delete call (Kubernetes
	// waits for both Pods to go).
	finishedSandboxDeleteTimeout = 2 * time.Minute
)

// releaseFinishedTaskSandbox removes the runner resources of a task that has
// reached a terminal status, in the background. It waits until the task has
// no in-flight operation and no running main-agent chat, then checks that the
// task is still terminal (a revive keeps its worker) and asks the runner to
// delete the worker, proxy and network. Errors are logged; a task the runner
// does not know is not an error.
func (s *Server) releaseFinishedTaskSandbox(taskID string) {
	if s.sandboxClient == nil || s.sandboxMode != sandbox.ModeRequired || taskID == "" {
		return
	}
	go s.releaseTaskSandboxWhenQuiet(taskID, func() bool {
		if s.m == nil {
			return false
		}
		t, ok := s.m.Task(taskID)
		return ok && isTerminalStatus(t.lifecycleSnapshot().Status)
	})
}

// releaseTaskSandboxWhenQuiet is the body of releaseFinishedTaskSandbox;
// stillFinished reports whether the task is still terminal and present.
func (s *Server) releaseTaskSandboxWhenQuiet(taskID string, stillFinished func() bool) {
	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}
	qctx, cancel := context.WithTimeout(parent, finishedSandboxQuietWait)
	err := s.waitTaskQuiescent(qctx, taskID)
	cancel()
	if err != nil {
		if parent.Err() == nil {
			log.Printf("[sandbox] task %s finished but stayed busy; its worker is kept: %v", taskID, err)
		}
		return
	}
	if !stillFinished() {
		return
	}
	dctx, cancel := context.WithTimeout(parent, finishedSandboxDeleteTimeout)
	defer cancel()
	if _, err := s.sandboxClient.Delete(dctx, taskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		log.Printf("[sandbox] release finished task %s container resources: %v", taskID, err)
		return
	}
}
