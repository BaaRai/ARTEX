package agent

import (
	"context"
	"errors"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"testing"
	"time"
)

func TestPlanningTransientFailureEventuallyRechecks(t *testing.T) {
	_, s, id := impactFixture(t)
	provider := &impactProvider{response: func(context.Context, int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", errors.New("fixture temporary transport failure")
	}}
	p := NewPlanner(provider, "fixture-default-profile", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	for range 3 {
		if _, _, err := p.Plan(t.Context(), id, nil, s, "Keep fixture goal open", nil, nil, nil); err == nil {
			t.Fatal("fixture expected a transport error")
		}
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := s.PlanningAllowed(t.Context(), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	impactRecord(t, map[string]any{"state": state.State, "failures": state.Failures, "next_check": state.NextCheck, "allowed_after_24h": allowed, "provider_calls": provider.calls})
	if !allowed {
		t.Error("temporary provider failure permanently suppresses polling without a graph change or Resume")
	}
}

func TestPlanningCredentialUpdateReopensPlanning(t *testing.T) {
	_, s, id := impactFixture(t)
	before, err := s.PlanningSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err = s.SavePlanningProgress(t.Context(), before, "stalled", "fixture no progress", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "fixture.invalid", Username: "fixture-user", Password: "fixture-only-not-a-real-secret", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	after, err := s.PlanningSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := s.PlanningAllowed(t.Context(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	impactRecord(t, map[string]any{"fingerprint_changed": before.Fingerprint != after.Fingerprint, "planning_allowed_after_credential_input": allowed})
	if !allowed {
		t.Error("new task credentials are invisible to recovery invalidation")
	}
}

func TestPlanningIntentContextHonorsCancellation(t *testing.T) {
	d, s, _ := impactFixture(t)
	id, err := s.AddIntent(map[string]any{"summary": "fixture intent"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`LOCK TABLE exploration_nodes IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(s, "worker")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	done := make(chan struct{})
	go func() { tools.renderIntentReferences(ctx, id); close(done) }()
	honored := false
	select {
	case <-done:
		honored = true
	case <-time.After(180 * time.Millisecond):
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("fixture failed to release blocked query")
	}
	impactRecord(t, map[string]any{"context_deadline_ms": 50, "returned_before_lock_release": honored, "elapsed_ms": time.Since(start).Milliseconds()})
	if !honored {
		t.Error("intent evidence rendering ignored cancellation while waiting for GetNode")
	}
}
