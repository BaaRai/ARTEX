package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
)

// B4: the pre-transport gate and noa's own 70% trim check (noaadapter
// estimateMessages, 4 chars/token, messages only) must agree on which sessions
// are healthy. noaBandRequest sits exactly AT noa's trim line — messages whose
// chars/4 equals 70% of the window — with protected overhead (system prompt,
// tool schemas, output reservation) that fits the window at the same rate.
// Before the fix the gate counted messages at 3 chars/token and refused the
// same session deterministically (ErrNoaBudget / ErrContextBudget).
func noaBandRequest(window int) llm.CompletionRequest {
	return llm.CompletionRequest{
		MaxTokens: 8192,
		System:    []string{strings.Repeat("sys", window*3/20/3)},                  // 30% of window in bytes
		Messages:  []llm.Message{llm.UserText(strings.Repeat("m", window*7/10*4))}, // chars/4 == 0.7*window
		Tools: []llm.ToolSchema{{Name: "big_tool", InputSchema: map[string]any{
			"type":        "object",
			"description": strings.Repeat("d", window*4/20), // ~20% of window once marshaled
		}}},
	}
}

// TestNoaGateAdmitsSessionAtNoasOwnHealthyLine is the RED half of B4: a request
// noa itself calls healthy (nothing past the trim line) must reach the provider.
func TestNoaGateAdmitsSessionAtNoasOwnHealthyLine(t *testing.T) {
	window := 200000
	inner := &countingProvider{}
	p := &noaBudgetProvider{Provider: inner, window: window}
	if _, _, _, err := p.Complete(t.Context(), noaBandRequest(window)); err != nil {
		t.Fatalf("gate refused a session at noa's own 70%% trim line: %v", err)
	}
	if inner.calls != 1 {
		t.Fatalf("provider calls=%d, want 1", inner.calls)
	}
}

// TestSideQuestionAdmitsContextAtNoasOwnHealthyLine proves the side-question
// gate uses the same admission line as noa: the same healthy snapshot must
// build without ErrContextBudget.
func TestSideQuestionAdmitsContextAtNoasOwnHealthyLine(t *testing.T) {
	window := 200000
	snap := sidequestion.Snapshot{Request: noaBandRequest(window), Model: sidequestion.Model{WindowTokens: window}}
	if _, err := sidequestion.BuildRequest(context.Background(), snap, "status?"); err != nil {
		if errors.Is(err, sidequestion.ErrContextBudget) {
			t.Fatalf("side-question gate stricter than noa's trim line: %v", err)
		}
		t.Fatal(err)
	}
}
