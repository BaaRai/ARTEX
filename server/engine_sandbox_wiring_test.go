package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// The engine attach path builds run info from the checked reader, which does
// not carry the per-exec refresh hooks: attaching there must wire the SAME
// hook set as the unchecked path (RefreshScope, ResolveDeny,
// NetworkAccessRules, ResolveUpstream). Without them a scope read error
// degrades to empty grants inside a running exec, block rules and target-gate
// declarations go stale or unavailable, and CurrentSandboxRunInfo loses its
// NETWORK_POLICY_UNAVAILABLE signals.
func TestEngineAttachWiresEveryPerExecRefreshHook(t *testing.T) {
	pg, _ := openFakeScopePG(t, []fakeScopeRow{
		{taskID: 6, kind: "domain", domain: "example.com", approvedByOperator: true},
	})
	e := NewEngine(&Manager{pg: pg})
	e.SetSandbox(&stubSandboxClient{execResp: sandbox.ExecResponse{ExitCode: 0, Stdout: "ok"}}, sandbox.ModeRequired, t.TempDir())

	ctx := e.withTaskSandbox(context.Background(), "6")
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok {
		t.Fatal("withTaskSandbox attached no run info")
	}
	if info.RefreshScope == nil {
		t.Fatal("engine attach dropped RefreshScope: a scope read error would be swallowed as empty grants")
	}
	if info.ResolveDeny == nil {
		t.Fatal("engine attach dropped ResolveDeny: block rules would go stale for the life of the run")
	}
	if info.NetworkAccessRules == nil {
		t.Fatal("engine attach dropped NetworkAccessRules: declarations lose the block policy")
	}
	if info.ResolveUpstream == nil {
		t.Fatal("engine attach dropped ResolveUpstream: a global_proxy change would not apply at the next exec")
	}
}

// The fail-closed transport gate survives the wiring: when global_proxy
// cannot be read, exec must refuse (NETWORK_POLICY_UNAVAILABLE) instead of
// dialing direct on an unknown transport, and the attached run info must
// KEEP the refresh hooks so a reused work context recovers at the next
// command once settings read again. Dropping the run info instead would
// land every later exec of the run on the missing-context "do not retry"
// path for its whole life, model_error retries included.
func TestEngineAttachRefusesWhenTransportUnknown(t *testing.T) {
	pg, store := openFakeScopePG(t, []fakeScopeRow{
		{taskID: 6, kind: "domain", domain: "example.com", approvedByOperator: true},
	})
	store.failSettings = true
	e := NewEngine(&Manager{pg: pg})
	e.SetSandbox(&stubSandboxClient{execResp: sandbox.ExecResponse{ExitCode: 0, Stdout: "ok"}}, sandbox.ModeRequired, t.TempDir())

	ctx := e.withTaskSandbox(context.Background(), "6")
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID != "6" {
		t.Fatal("attach must keep fail-closed run info with the refresh hooks (unknown transport must not become direct, and the run must not strand)")
	}
	if info.ResolveUpstream == nil || info.RefreshScope == nil {
		t.Fatal("fail-closed attach dropped the refresh hooks: the run could never recover")
	}
	if _, err := agent.CurrentSandboxRunInfo(ctx); err == nil || !strings.Contains(err.Error(), "NETWORK_POLICY_UNAVAILABLE") {
		t.Fatalf("exec must refuse while the transport read fails, got %v", err)
	}
	// Recovery: runIntent reuses this context across retries; once the
	// settings read succeeds again the next command proceeds with fresh grants.
	store.failSettings = false
	fresh, err := agent.CurrentSandboxRunInfo(ctx)
	if err != nil {
		t.Fatalf("recovery after the settings read returns: %v", err)
	}
	if fresh.TaskID != "6" {
		t.Fatalf("recovered run info lost the task: %+v", fresh)
	}
}
