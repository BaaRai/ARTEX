package telemetry

import (
	"testing"

	"go.opentelemetry.io/otel/trace/noop"
)

// A restore returned by an earlier SetTracerProvider must not undo a
// provider installed after it.
func TestSetTracerProviderRestoreDoesNotClobberNewer(t *testing.T) {
	t.Cleanup(func() { SetTracerProvider(nil) })
	SetTracerProvider(nil)

	restoreFirst := SetTracerProvider(noop.NewTracerProvider())
	restoreSecond := SetTracerProvider(noop.NewTracerProvider())

	// Stale restore: the second provider is current, so this is a no-op
	// and spans stay on.
	restoreFirst()
	if !Enabled() {
		t.Fatal("stale restore turned spans off; the newer provider should still be active")
	}
	// Restoring the current (second) provider brings back the first one,
	// so spans are still on; only restoring that turns them off.
	restoreSecond()
	if !Enabled() {
		t.Fatal("restoring the second provider should bring back the first")
	}
	SetTracerProvider(nil)
	if Enabled() {
		t.Fatal("SetTracerProvider(nil) should turn spans off")
	}

	// In-order restores still unwind fully.
	restoreFirst = SetTracerProvider(noop.NewTracerProvider())
	restoreSecond = SetTracerProvider(noop.NewTracerProvider())
	restoreSecond()
	restoreFirst()
	if Enabled() {
		t.Fatal("in-order restores should turn spans back off")
	}
}

// A second restore call must not undo a provider installed after the first.
func TestSetTracerProviderRestoreIsIdempotent(t *testing.T) {
	t.Cleanup(func() { SetTracerProvider(nil) })
	SetTracerProvider(nil)
	restore := SetTracerProvider(noop.NewTracerProvider())
	restore()
	if Enabled() {
		t.Fatal("restore should turn spans back off")
	}
	SetTracerProvider(noop.NewTracerProvider())
	restore()
	if !Enabled() {
		t.Fatal("second restore clobbered the newer provider")
	}
}

// Disabled installations must not share an identity: a stale restore
// from before a later disable must not resurrect the earlier provider.
func TestStaleRestoreDoesNotUndoLaterDisable(t *testing.T) {
	t.Cleanup(func() { SetTracerProvider(nil) })
	SetTracerProvider(nil)
	restoreDisabled := SetTracerProvider(nil)
	SetTracerProvider(noop.NewTracerProvider())
	SetTracerProvider(nil)
	restoreDisabled()
	if Enabled() {
		t.Fatal("stale restore resurrected a provider after a later disable")
	}
}
