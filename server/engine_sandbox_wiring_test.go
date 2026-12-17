package server

import (
	"context"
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
// cannot be read, the attach must still refuse (missing-context path) instead
// of dialing direct on an unknown transport.
func TestEngineAttachRefusesWhenTransportUnknown(t *testing.T) {
	pg, store := openFakeScopePG(t, []fakeScopeRow{
		{taskID: 6, kind: "domain", domain: "example.com", approvedByOperator: true},
	})
	store.failSettings = true
	e := NewEngine(&Manager{pg: pg})
	e.SetSandbox(&stubSandboxClient{execResp: sandbox.ExecResponse{ExitCode: 0, Stdout: "ok"}}, sandbox.ModeRequired, t.TempDir())

	ctx := e.withTaskSandbox(context.Background(), "6")
	if _, ok := agent.SandboxRunInfoFromContext(ctx); ok {
		t.Fatal("attach must refuse when the operator global_proxy read fails (unknown transport must not become direct)")
	}
}
