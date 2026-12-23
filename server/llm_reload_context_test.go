package server

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

func TestReloadLLMAdmissionObservesContext(t *testing.T) {
	s := &Server{}
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = s.reloadLLMWithContext(t.Context(), func() (agent.Config, bool) {
			close(entered)
			<-release
			return agent.Config{}, false
		})
	}()
	defer func() {
		close(release)
		<-done
	}()
	<-entered

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	loadCalled := false
	_, _, err := s.reloadLLMWithContext(ctx, func() (agent.Config, bool) {
		loadCalled = true
		return agent.Config{}, false
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reload admission error = %v, want context deadline exceeded", err)
	}
	if loadCalled {
		t.Fatal("reload read configuration after its admission context expired")
	}
}

func TestReapplyActiveProfileLogsAdmissionError(t *testing.T) {
	s := &Server{}
	s.llmReloadOnce.Do(func() {
		s.llmReload = make(chan struct{}, 1)
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	var logs bytes.Buffer
	oldOutput := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(oldOutput) })

	if got := s.reapplyActiveProfileWithContext(ctx); got != "failed" {
		t.Fatalf("reapply status = %q, want failed", got)
	}
	if got := logs.String(); !strings.Contains(got, "reapply active profile failed: context canceled") {
		t.Fatalf("reapply admission error was not logged: %q", got)
	}
}
