package server

import "testing"

func TestEmergencyStopLatch(t *testing.T) {
	e := &Engine{}
	if e.EmergencyStopEngaged() {
		t.Fatal("latch should start disengaged")
	}
	// With no manager wired, EmergencyStop still latches and returns no ids.
	if ids := e.EmergencyStop(); ids != nil {
		t.Fatalf("expected nil ids with no manager, got %v", ids)
	}
	if !e.EmergencyStopEngaged() {
		t.Fatal("latch should be engaged after EmergencyStop")
	}
	e.ClearEmergencyStop()
	if e.EmergencyStopEngaged() {
		t.Fatal("latch should be disengaged after ClearEmergencyStop")
	}
}
