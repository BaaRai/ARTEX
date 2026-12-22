package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The planner's intent view must carry why a direction was blocked, otherwise
// it cannot choose between a retry, a wait and a different angle.
func TestCompactIntentsCarriesBlockedReason(t *testing.T) {
	nodes := []*db.Node{
		{ID: 7, Kind: db.KindIntent, State: "blocked", BlockedReason: "egress_scope", Payload: json.RawMessage(`{"summary":"probe the portal"}`)},
		{ID: 8, Kind: db.KindIntent, State: "done", Payload: json.RawMessage(`{"summary":"map the login"}`)},
	}
	out := compactIntents(nodes, nil, nil)
	if got := out[0]["blocked_reason"]; got != "egress_scope" {
		t.Fatalf("blocked_reason = %v, want egress_scope", got)
	}
	if _, ok := out[1]["blocked_reason"]; ok {
		t.Fatalf("an unblocked intent must not carry a reason: %v", out[1])
	}
}
