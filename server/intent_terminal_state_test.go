package server

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/harness"
)

// A finished run is only "done" (covered) when it actually persisted
// something. max_turns and timeouts are never completion, and an error is
// blocked whatever it wrote.
func TestIntentTerminalState(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		reason harness.TerminalReason
		wrote  agent.WriteCounts
		want   string
	}{
		{"completed with writes", nil, harness.ReasonCompleted, agent.WriteCounts{Facts: 1}, "done"},
		{"completed with an asset", nil, harness.ReasonCompleted, agent.WriteCounts{Assets: 3}, "done"},
		{"completed with zero writes is not covered", nil, harness.ReasonCompleted, agent.WriteCounts{}, "exhausted"},
		{"max turns", nil, harness.ReasonMaxTurns, agent.WriteCounts{Facts: 2}, "exhausted"},
		{"timeout", nil, harness.ReasonTimeout, agent.WriteCounts{Facts: 2}, "exhausted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := intentTerminalState(tt.err, tt.reason, tt.wrote); got != tt.want {
				t.Fatalf("intentTerminalState() = %q, want %q", got, tt.want)
			}
		})
	}
}

// A pause that lands after the run finished must keep the completed result;
// one that cancelled a run mid-flight returns the intent to the frontier.
func TestPauseRollsBackIntent(t *testing.T) {
	if pauseRollsBackIntent(true, nil) {
		t.Fatal("a pause after a successful run rolled the intent back")
	}
	if !pauseRollsBackIntent(true, errors.New("context canceled")) {
		t.Fatal("a pause during a failed run must return it to the frontier")
	}
	if pauseRollsBackIntent(false, errors.New("x")) {
		t.Fatal("without a pause nothing rolls back")
	}
}
