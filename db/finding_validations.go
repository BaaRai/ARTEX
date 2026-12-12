package db

import (
	"context"
	"errors"
)

// ErrFindingNeedsValidation is returned by the status setters when a
// top-N-class finding is being marked confirmed without a passing
// deterministic validation and without the operator override.
var ErrFindingNeedsValidation = errors.New("finding needs a passing deterministic validation before it can be marked confirmed")

// operatorOverrideKey marks requests made by a human through the HTTP status
// handlers: humans confirm on judgment, so the gate steps aside (onda 2.4).
type operatorOverrideKey struct{}

// WithOperatorOverride returns a ctx that exempts the confirmed-gate.
func WithOperatorOverride(ctx context.Context) context.Context {
	return context.WithValue(ctx, operatorOverrideKey{}, true)
}

// HasOperatorOverride reports whether ctx carries the human-confirmation mark.
func HasOperatorOverride(ctx context.Context) bool {
	v, _ := ctx.Value(operatorOverrideKey{}).(bool)
	return v
}
