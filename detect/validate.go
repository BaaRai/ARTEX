package detect

import (
	"context"
	"encoding/json"
)

// Validator compiles and validates one Sigma rule against lab telemetry (issue #90). The engine owns what is
// asked: the rule text is the bytes that passed CheckSigma, and the window comes from the stored snapshot. The
// model chooses neither the query nor the window. The server holds a Validator only when a workspace is
// configured; without one the engine records every rule as unvalidated and logs the compile and validate steps
// as skipped with the code no_workspace.
type Validator interface {
	Validate(ctx context.Context, req ValidateRequest) (ValidateResult, error)
}

// ValidateRequest is the whole input of a validation: nothing in it is chosen by the model except the Sigma text.
type ValidateRequest struct {
	RunID      int64
	Stage      string
	DataSource string
	Technology string
	Sigma      string
	Window     TimeWindow
	HasWindow  bool
}

// Validation states a Validator may return.
const (
	StateValidated    = "validated"
	StateNoisy        = "noisy"
	StateNoHit        = "no_hit"
	StateTelemetryGap = "telemetry_gap"
	StateSyntaxError  = "syntax_error"
	StateInconclusive = "inconclusive"
	StateUnvalidated  = "unvalidated"
)

// ValidateResult is the verdict on one rule. Message is code-owned text from the compiler, never model text.
type ValidateResult struct {
	State        string
	PositiveHits *int
	BaselineHits *int
	Message      string
	Detail       json.RawMessage
}

// Repairable reports whether a verdict starts a repair round: a syntax error or no hit in the attack window.
func (r ValidateResult) Repairable() bool {
	return r.State == StateSyntaxError || r.State == StateNoHit
}
