package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// egress_status shows the recent sandbox refusals and the policy state without
// connecting, so a worker can tell a scope refusal from a network failure.
func TestEgressStatusReportsRecentDenials(t *testing.T) {
	tsx := NewToolSet(nil, "worker")
	tsx.SetTaskID(41)
	tsx.SetEgressDenials(func(id int64) []EgressDeniedHost {
		if id != 41 {
			t.Fatalf("source called with task %d", id)
		}
		return []EgressDeniedHost{{Host: "X.Example", LastDeny: "2026-12-11T02:11:00Z", Approved: true}}
	})
	res, err := tsx.egressStatusReport(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Flatten(); !strings.Contains(out, "approved_now x.example") || !strings.Contains(out, `"connection_attempted":false`) {
		t.Fatalf("report = %s", out)
	}

	// Without a mandatory sandbox there is no policy to consult; that is not an
	// outage and must be said so.
	res, err = tsx.egressStatusReport(context.Background(), json.RawMessage(`{"host":"x.example"}`))
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Flatten(); !strings.Contains(out, "policy_unavailable") {
		t.Fatalf("host report = %s", out)
	}
}
