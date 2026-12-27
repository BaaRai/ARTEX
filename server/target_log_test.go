package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// wantPrivateLog checks that the log names the task and the reason, and holds
// nothing of the task text.
func wantPrivateLog(t *testing.T, logged, taskID, reason string) {
	t.Helper()
	if !strings.Contains(logged, "task "+taskID+": ") || !strings.Contains(logged, reason) {
		t.Errorf("log %q does not say %q for task %s", logged, reason, taskID)
	}
	for _, private := range []string{"example", "s3cret", "Acme"} {
		if strings.Contains(logged, private) {
			t.Errorf("log %q holds %q from the task text", logged, private)
		}
	}
}

// A task text can hold credentials and names of customers. When it gives no
// target, the log says only for which task and why.
func TestRefusedTargetKeepsTaskTextOutOfLog(t *testing.T) {
	const private = "Acme login admin:s3cret. Do not test docs.example.org"
	s := &Server{m: &Manager{}}

	sink, _ := captureLogSink(t)
	if got, ok := s.permittedSeedTarget(&Task{ID: "41"}, private); ok {
		t.Fatalf("got target %+v", got)
	}
	wantPrivateLog(t, sinkText(sink), "41", "no permitted target")

	sink, _ = captureLogSink(t)
	s.seed(&Task{ID: "42"}, private)
	wantPrivateLog(t, sinkText(sink), "42", "no target")
}

// The same with the rules of a stored task, for the operator scope and for a
// root that cannot be stored.
func TestRefusedTaskKeepsTargetOutOfLog(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	task, err := m.CreateTaskWithOptions("Acme login admin:s3cret. Do not test docs.example.org", "Audit https://docs.example.org/s3cret", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "blocked.example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	s := &Server{m: m}

	sink, _ := captureLogSink(t)
	if got, ok := s.permittedSeedTarget(task, "Acme s3cret: test https://blocked.example.com"); ok {
		t.Fatalf("got target %+v", got)
	}
	wantPrivateLog(t, sinkText(sink), task.ID, "no permitted target")

	sink, _ = captureLogSink(t)
	s.seedInitialOperatorScope(task, task.Goal, false)
	wantPrivateLog(t, sinkText(sink), task.ID, "no initial operator scope")

	// Without a database there is no root asset.
	broken, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := broken.Close(); err != nil {
		t.Fatal(err)
	}
	sink, _ = captureLogSink(t)
	if (&Server{m: broken}).seedRoot(task, seedTarget{"https", "shop.example.com", 443, ""}) {
		t.Fatal("a root was created on a closed database")
	}
	wantPrivateLog(t, sinkText(sink), task.ID, "could not create the root asset")
}
