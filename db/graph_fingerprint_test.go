package db

import "testing"

// Needs PostgreSQL (ARTEX_PG_DSN); skips without it.
func TestGraphFingerprintTracksPlanningChangesOnly(t *testing.T) {
	_, s, _ := planningFixture(t)
	fp := func() string {
		t.Helper()
		v, err := s.GraphFingerprint()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	start := fp()
	if start == "" || fp() != start {
		t.Fatalf("fingerprint must be stable and non-empty with a goal present, got %q", start)
	}
	intent, err := s.AddNode("intent", map[string]any{"summary": "probe login"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	added := fp()
	if added == start {
		t.Fatal("adding an intent did not change the fingerprint")
	}
	token, err := s.ClaimIntentToken(intent, "worker-1")
	if err != nil || token == "" {
		t.Fatalf("claim: token=%q err=%v", token, err)
	}
	claimed := fp()
	if claimed == added {
		t.Fatal("claiming an intent (open -> running) did not change the fingerprint")
	}
	if err := s.HeartbeatIntentClaim(intent, token); err != nil {
		t.Fatal(err)
	}
	if fp() != claimed {
		t.Fatal("a lease heartbeat changed the fingerprint; it must not wake the planner")
	}
	if _, err := s.AddNode("fact", map[string]any{"summary": "login form found"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if fp() == claimed {
		t.Fatal("recording a fact did not change the fingerprint")
	}
}
