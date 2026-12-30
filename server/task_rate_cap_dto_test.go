package server

import (
	"reflect"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

func TestTaskRateCapInputConversion(t *testing.T) {
	t.Parallel()

	if (*taskRateCapInput)(nil).toCap() != nil {
		t.Fatal("nil rate cap input should convert to nil cap")
	}
	if (*taskMutationCapInput)(nil).toCap() != nil {
		t.Fatal("nil mutation cap input should convert to nil cap")
	}
	if rateCapInputFrom(nil) != nil || mutationCapInputFrom(nil) != nil {
		t.Fatal("nil cap should convert to nil input")
	}

	rc := (&taskRateCapInput{RunRPS: 2, RunBurst: 4, HostRPS: 1, HostBurst: 2, MaxWaitSeconds: 1.5}).toCap()
	want := &ratecap.RateCap{RunRPS: 2, RunBurst: 4, HostRPS: 1, HostBurst: 2, MaxWait: 1500 * time.Millisecond}
	if !reflect.DeepEqual(rc, want) {
		t.Fatalf("rate cap = %+v, want %+v", rc, want)
	}

	mc := (&taskMutationCapInput{WindowSeconds: 30, Max: 5, PauseSeconds: 120}).toCap()
	wantMut := &ratecap.MutationCap{Window: 30 * time.Second, Max: 5, Pause: 2 * time.Minute}
	if !reflect.DeepEqual(mc, wantMut) {
		t.Fatalf("mutation cap = %+v, want %+v", mc, wantMut)
	}

	// Round-trip domain -> input -> domain is lossless for whole-second values.
	if got := rateCapInputFrom(want).toCap(); !reflect.DeepEqual(got, want) {
		t.Fatalf("rate cap round-trip = %+v, want %+v", got, want)
	}
	if got := mutationCapInputFrom(wantMut).toCap(); !reflect.DeepEqual(got, wantMut) {
		t.Fatalf("mutation cap round-trip = %+v, want %+v", got, wantMut)
	}

	// Zero seconds is no wait; a negative value is kept negative (not clamped to
	// zero) so Validate rejects it rather than reading it as off.
	if secondsToDuration(0) != 0 {
		t.Fatal("zero seconds should be zero duration")
	}
	if secondsToDuration(-5) != -5*time.Second {
		t.Fatalf("a negative seconds value must stay negative, got %s", secondsToDuration(-5))
	}
	// A negative smaller than a nanosecond must not truncate to zero: it stays
	// negative so Validate rejects it rather than reading it as a valid no-wait.
	if d := secondsToDuration(-1e-10); d >= 0 {
		t.Fatalf("a sub-nanosecond negative must stay negative, got %s", d)
	}
	if rcNeg := (&taskRateCapInput{RunRPS: 1, RunBurst: 1, MaxWaitSeconds: -1e-10}).toCap(); rcNeg == nil || rcNeg.Validate() == nil {
		t.Fatalf("a rate cap with a tiny negative MaxWait must fail Validate, got %+v", rcNeg)
	}
	if mcNeg := (&taskMutationCapInput{WindowSeconds: -1e-10, Max: 1, PauseSeconds: 1}).toCap(); mcNeg == nil || mcNeg.Validate() == nil {
		t.Fatalf("a mutation cap with a tiny negative window must fail Validate, got %+v", mcNeg)
	}
}
