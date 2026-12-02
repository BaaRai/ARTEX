package agent

import "context"

// TrapReport is what a worker's report_trap tool call delivers up to the
// engine (#767 Slice 2): the artifact's content hash, where it was seen, and
// why it was judged malicious.
type TrapReport struct {
	ArtifactHash string
	ArtifactPath string
	Reason       string
}

// TrapReporter is invoked once per report_trap call. The engine wires it per
// intent run (server/engine.go runIntent) to persist the trap (db.RecordTaskTrap)
// and to stop the whole task immediately (not just this worker) — a trapped
// artifact is a task-level incident, not a per-worker concern, and other
// workers in the same task must not go on to load the same artifact before an
// operator has looked at it.
type TrapReporter func(ctx context.Context, r TrapReport) error

type trapReporterKey struct{}

// WithTrapReporter attaches the trap-report callback to ctx. Modeled on
// WithSeedWriteNotify / WithGateConstantHooks: a per-run context value read by
// the worker tool, not a ToolSet field, so it can be wired without touching
// Worker.Execute's signature.
func WithTrapReporter(ctx context.Context, fn TrapReporter) context.Context {
	return context.WithValue(ctx, trapReporterKey{}, fn)
}

func trapReporterFromContext(ctx context.Context) TrapReporter {
	fn, _ := ctx.Value(trapReporterKey{}).(TrapReporter)
	return fn
}
