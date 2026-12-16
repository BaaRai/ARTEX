package server

import "testing"

func TestEmergencyStopLatch(t *testing.T) {
	e := &Engine{}
	if e.EmergencyStopEngaged() {
		t.Fatal("latch should start disengaged")
	}
	// With no manager wired, EmergencyStop still latches and returns no ids and
	// no persistence failures.
	if ids, failed := e.EmergencyStop(); ids != nil || len(failed) != 0 {
		t.Fatalf("expected nil ids and no failures with no manager, got ids=%v failed=%v", ids, failed)
	}
	if !e.EmergencyStopEngaged() {
		t.Fatal("latch should be engaged after EmergencyStop")
	}
	e.ClearEmergencyStop()
	if e.EmergencyStopEngaged() {
		t.Fatal("latch should be disengaged after ClearEmergencyStop")
	}
}
