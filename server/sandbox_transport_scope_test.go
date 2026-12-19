package server

import (
	"errors"
	"testing"
)

// A global_proxy read failure is a TRANSPORT failure, not a scope failure:
// the operator's egress transport is unknown, but the approved grants read
// cleanly. Callers that persist scope (the egress-guard export) must be able
// to tell the two apart: aborting their whole run on an unrelated settings
// read failure leaves the guard with stale grants (revoked destinations stay
// reachable), while the exec path keeps its own fail-closed gate on the
// transport sentinel. A genuine scope failure must still clear the grants.
func TestCheckedReadSeparatesTransportFromScopeErrors(t *testing.T) {
	pg, store := openFakeScopePG(t, []fakeScopeRow{
		{taskID: 6, kind: "domain", domain: "example.com", approvedByOperator: true},
	})
	store.failSettings = true

	info, err := taskSandboxRunInfoChecked(pg, t.TempDir(), "6")
	if err == nil || !errors.Is(err, errGlobalProxyRead) {
		t.Fatalf("transport failure must surface on the sentinel, got %v", err)
	}
	if len(info.ScopeDomains) != 1 || info.ScopeDomains[0] != "example.com" {
		t.Fatalf("a transport-only read failure must not clear complete scope grants, got %v", info.ScopeDomains)
	}

	// A genuine scope failure (unparseable task id) still clears the grants.
	pg2, _ := openFakeScopePG(t, nil)
	info2, err2 := taskSandboxRunInfoChecked(pg2, t.TempDir(), "not-a-task-id")
	if err2 == nil {
		t.Fatal("invalid task id must fail the checked read")
	}
	if len(info2.ScopeDomains) != 0 || len(info2.ScopeCIDRs) != 0 {
		t.Fatalf("a scope failure must never expose grants, got %v / %v", info2.ScopeDomains, info2.ScopeCIDRs)
	}
}
