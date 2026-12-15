package server

import "testing"

func TestClassifyOutcome(t *testing.T) {
	cases := []struct {
		status    int
		transport bool
		want      targetOutcome
	}{
		{200, false, outcomeOK},
		{301, false, outcomeOK},
		{404, false, outcomeOK},
		{429, false, outcomeRateLimited},
		{403, false, outcomeChallenged},
		{503, false, outcomeChallenged},
		{500, false, outcomeServerError},
		{502, false, outcomeServerError},
		{0, true, outcomeTransportError},
	}
	for _, c := range cases {
		if got := classifyOutcome(c.status, c.transport); got != c.want {
			t.Errorf("classifyOutcome(%d,%v)=%d want %d", c.status, c.transport, got, c.want)
		}
	}
}

func TestRecordHealth(t *testing.T) {
	var counter int64
	th := 3

	// A streak of bad outcomes fires exactly once at the threshold.
	if recordHealth(&counter, outcomeRateLimited, th) {
		t.Fatal("fired too early (1)")
	}
	if recordHealth(&counter, outcomeChallenged, th) {
		t.Fatal("fired too early (2)")
	}
	if !recordHealth(&counter, outcomeServerError, th) {
		t.Fatal("should fire at threshold (3)")
	}
	// Counter reset after firing; next bad outcome starts a new streak.
	if recordHealth(&counter, outcomeRateLimited, th) {
		t.Fatal("should not fire immediately after reset")
	}

	// An OK outcome resets the streak.
	counter = 0
	recordHealth(&counter, outcomeRateLimited, th)
	recordHealth(&counter, outcomeRateLimited, th)
	if recordHealth(&counter, outcomeOK, th) {
		t.Fatal("OK must never fire")
	}
	if counter != 0 {
		t.Fatalf("OK must reset streak, got %d", counter)
	}
	if recordHealth(&counter, outcomeRateLimited, th) {
		t.Fatal("after reset, one bad outcome must not fire")
	}
}
