package server

import (
	"strings"
	"testing"
	"time"
)

func TestPlanningHeldMessage(t *testing.T) {
	next := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	got := planningHeldMessage("empty round", 3, &next)
	for _, want := range []string{"3 consecutive", "empty round", "operator input", "2026-12-18T09:00:00Z"} {
		if !strings.Contains(got, want) {
			t.Fatalf("planningHeldMessage() = %q, missing %q", got, want)
		}
	}
	if bare := planningHeldMessage("", 1, nil); strings.Contains(bare, "next automatic") {
		t.Fatalf("planningHeldMessage() = %q, must not name a check when none is scheduled", bare)
	}
}
