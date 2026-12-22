package server

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/harness"
)

// Only transient model errors are worth replaying the whole intent for;
// deterministic provider rejections must fail over or settle instead.
func TestRetryableWorkerModelError(t *testing.T) {
	tests := []struct {
		name   string
		reason harness.TerminalReason
		err    error
		want   bool
	}{
		{"transient reset", harness.ReasonModelError, errors.New("read tcp: connection reset by peer"), true},
		{"context too long", harness.ReasonModelError, errors.New("error: maximum context length is 200000 tokens"), false},
		{"deterministic 400", harness.ReasonModelError, errors.New("provider: status 400: bad request"), false},
		{"rate limited is transient", harness.ReasonModelError, errors.New("provider: status 429: rate limited"), true},
		{"noa budget", harness.ReasonModelError, agent.ErrNoaBudget, false},
		{"not a model error", harness.ReasonCompleted, errors.New("reset"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := retryableWorkerModelError(tt.reason, tt.err); got != tt.want {
				t.Fatalf("retryableWorkerModelError(%v, %v) = %v, want %v", tt.reason, tt.err, got, tt.want)
			}
		})
	}
}
