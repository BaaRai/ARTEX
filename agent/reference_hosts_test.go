package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestSandboxEgressPolicyAppliesReferenceHosts(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })

	base := SandboxRunInfo{
		TaskID:         "7",
		ScopeDomains:   []string{"target.example"},
		ReferenceHosts: []string{"github.com", "raw.githubusercontent.com", "reference.gov"},
		DenyRules:      []sandbox.DenyRule{{Kind: "fuzzy_domain", Pattern: ".gov"}},
	}
	ctx := WithSandboxRunInfo(t.Context(), base)
	pol := SandboxEgressPolicy(ctx)
	for _, host := range []string{"target.example", "sub.target.example", "github.com", "raw.githubusercontent.com"} {
		if !pol.AllowsDomain(host) || !pol.HostInScope(host) {
			t.Errorf("SandboxEgressPolicy denied %q", host)
		}
	}
	for _, host := range []string{"api.github.com", "www.raw.githubusercontent.com", "reference.gov"} {
		if pol.AllowsDomain(host) || pol.HostInScope(host) {
			t.Errorf("SandboxEgressPolicy allowed %q", host)
		}
	}

	// Target-side code leaves reference hosts out.
	targetPol := SandboxTargetEgressPolicy(ctx)
	if !targetPol.AllowsDomain("sub.target.example") {
		t.Fatal("target policy lost the task scope")
	}
	for _, host := range []string{"github.com", "raw.githubusercontent.com"} {
		if targetPol.AllowsDomain(host) || targetPol.HostInScope(host) {
			t.Errorf("SandboxTargetEgressPolicy allowed reference host %q", host)
		}
	}

	// No egress of its own: reference hosts add nothing.
	noEgressCtx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
		TaskID:         "8",
		ReferenceHosts: []string{"github.com"},
	})
	if pol := SandboxEgressPolicy(noEgressCtx); pol.AllowsDomain("github.com") || pol.HostInScope("github.com") {
		t.Fatal("reference host applied without task egress")
	}
}

func TestSandboxEgressPolicyRefreshesReferenceHosts(t *testing.T) {
	refs := []string{"github.com"}
	var refErr error
	info := SandboxRunInfo{
		TaskID:         "7",
		ScopeDomains:   []string{"target.example"},
		ReferenceHosts: refs,
		RefreshScope: func(context.Context) ([]string, []string, error) {
			return []string{"target.example"}, nil, nil
		},
		RefreshReferenceHosts: func(context.Context) ([]string, error) { return refs, refErr },
	}
	ctx := WithSandboxRunInfo(t.Context(), info)
	pol := SandboxEgressPolicy(ctx)
	if !pol.AllowsDomain("github.com") || pol.AllowsDomain("crt.sh") {
		t.Fatal("initial reference hosts wrong")
	}
	refs = []string{"crt.sh"}
	if pol.AllowsDomain("github.com") || !pol.AllowsDomain("crt.sh") {
		t.Fatal("policy did not pick up changed reference hosts")
	}
	refErr = errors.New("settings unreadable")
	if _, err := CurrentSandboxRunInfo(ctx); err == nil || !strings.Contains(err.Error(), "NETWORK_POLICY_UNAVAILABLE") {
		t.Fatalf("CurrentSandboxRunInfo error = %v, want fail-closed policy error", err)
	}
	if _, ok := ResolveSandboxRunInfo(ctx); ok {
		t.Fatal("ResolveSandboxRunInfo reported usable grants after reference hosts read failure")
	}
	if pol.AllowsDomain("crt.sh") || pol.HostInScope("target.example") {
		t.Fatal("policy used stale grants after reference hosts read failure")
	}
}

type referenceCaptureRunner struct {
	req sandbox.ExecRequest
}

func (r *referenceCaptureRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.req = req
	return sandbox.ExecResponse{ExitCode: 0}, nil
}

func (r *referenceCaptureRunner) CancelExec(context.Context, string, string) error { return nil }

func TestExecInSandboxPassesReferenceHostsSeparately(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: &referenceCaptureRunner{}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	runner := CurrentSandboxExecutor().Runner.(*referenceCaptureRunner)
	refs := []string{"github.com"}
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:         "ref-exec",
		ScopeDomains:   []string{"target.example"},
		ReferenceHosts: refs,
		RefreshScope: func(context.Context) ([]string, []string, error) {
			return []string{"target.example"}, nil, nil
		},
		RefreshReferenceHosts: func(context.Context) ([]string, error) { return refs, nil },
	})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatalf("ExecInSandbox: %v", err)
	}
	if len(runner.req.ScopeDomains) != 1 || runner.req.ScopeDomains[0] != "target.example" {
		t.Fatalf("runner ScopeDomains = %v, want base scope only", runner.req.ScopeDomains)
	}
	if len(runner.req.ReferenceHosts) != 1 || runner.req.ReferenceHosts[0] != "github.com" {
		t.Fatalf("runner ReferenceHosts = %v, want [github.com]", runner.req.ReferenceHosts)
	}
	refs = []string{"crt.sh"}
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatalf("ExecInSandbox refresh: %v", err)
	}
	if len(runner.req.ReferenceHosts) != 1 || runner.req.ReferenceHosts[0] != "crt.sh" {
		t.Fatalf("runner ReferenceHosts after refresh = %v, want [crt.sh]", runner.req.ReferenceHosts)
	}
}

func TestNetworkAccessReportsReferenceHost(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	noRules := func(context.Context) ([]db.AssetInterceptRule, error) { return nil, nil }

	call := func(t *testing.T, info SandboxRunInfo, host string) (string, *networkScopeRecorder) {
		t.Helper()
		store := &networkScopeRecorder{}
		in, _ := json.Marshal(map[string]string{"host": host, "reason": "references"})
		res, err := declareNetworkAccess(WithSandboxRunInfo(t.Context(), info), 7, store, in)
		if err != nil {
			t.Fatalf("declareNetworkAccess(%s): %v", host, err)
		}
		return res.Flatten(), store
	}

	base := SandboxRunInfo{
		TaskID:             "7",
		ScopeDomains:       []string{"target.example"},
		ReferenceHosts:     []string{"github.com"},
		NetworkAccessRules: noRules,
	}
	out, store := call(t, base, "github.com")
	if !strings.Contains(out, `"status":"reference_host"`) || !strings.Contains(out, "reference host: look-ups only, not a target") {
		t.Fatalf("network_access reference host: %s", out)
	}
	if len(store.rows) != 0 {
		t.Fatal("reference host created an approval request")
	}

	// Exact match only: a subdomain is not opened by reference_hosts.
	out, store = call(t, base, "api.github.com")
	if !strings.Contains(out, `"status":"approval_pending"`) || strings.Contains(out, `"status":"reference_host"`) || len(store.rows) != 1 {
		t.Fatalf("reference host subdomain: %s rows=%d", out, len(store.rows))
	}

	// Scope wins when it covers the host too.
	scopeWins := base
	scopeWins.ScopeDomains = []string{"github.com"}
	out, store = call(t, scopeWins, "github.com")
	if !strings.Contains(out, `"status":"in_scope"`) || strings.Contains(out, `"status":"reference_host"`) || len(store.rows) != 0 {
		t.Fatalf("scope-covered host: %s rows=%d", out, len(store.rows))
	}

	// No task egress: the reference list adds nothing, so this is a normal request.
	noEgress := base
	noEgress.ScopeDomains = nil
	out, store = call(t, noEgress, "github.com")
	if !strings.Contains(out, `"status":"approval_pending"`) || strings.Contains(out, `"status":"reference_host"`) || len(store.rows) != 1 {
		t.Fatalf("reference host without task egress: %s rows=%d", out, len(store.rows))
	}

	// Block rules win over reference hosts (exact and built-in-style fuzzy .gov).
	blocked := base
	blocked.NetworkAccessRules = func(context.Context) ([]db.AssetInterceptRule, error) {
		return []db.AssetInterceptRule{
			{Enabled: true, Kind: "exact_domain", Pattern: "github.com"},
			{Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov"},
		}, nil
	}
	out, store = call(t, blocked, "github.com")
	if !strings.Contains(out, `"status":"denied"`) || len(store.rows) != 0 {
		t.Fatalf("blocked reference host: %s rows=%d", out, len(store.rows))
	}
	gov := base
	gov.ReferenceHosts = []string{"reference.gov"}
	gov.NetworkAccessRules = blocked.NetworkAccessRules
	out, store = call(t, gov, "reference.gov")
	if !strings.Contains(out, `"status":"denied"`) || len(store.rows) != 0 {
		t.Fatalf("fuzzy-blocked reference host: %s rows=%d", out, len(store.rows))
	}

	// Unreadable setting fails closed rather than falling back to stale grants.
	failing := base
	failing.RefreshReferenceHosts = func(context.Context) ([]string, error) { return nil, errors.New("settings unreadable") }
	store = &networkScopeRecorder{}
	in, _ := json.Marshal(map[string]string{"host": "github.com", "reason": "references"})
	res, _ := declareNetworkAccess(WithSandboxRunInfo(t.Context(), failing), 7, store, in)
	if !res.IsError || !strings.Contains(res.Flatten(), "NETWORK_POLICY_UNAVAILABLE") || len(store.rows) != 0 {
		t.Fatalf("unreadable setting: %s rows=%d", res.Flatten(), len(store.rows))
	}
}

func TestRenderEgressDenialsReferenceHost(t *testing.T) {
	env := newDataEnvelope()
	out := renderEgressDenials([]EgressDeniedHost{
		{Host: "dns.google", LastDeny: "2026-12-11T02:12:00Z"},
		{Host: "github.com", LastDeny: "2026-12-11T02:11:00Z", Reference: true},
		{Host: "www.example.co.th", LastDeny: "2026-12-11T02:10:00Z", Approved: true},
	}, env)
	for _, want := range []string{
		"approved_now www.example.co.th",
		"reference_host github.com",
		"not_approved dns.google",
		"reference host: look-ups only, not a target",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("block misses %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "approved_now") > strings.Index(out, "reference_host") ||
		strings.Index(out, "reference_host") > strings.Index(out, "not_approved dns.google") {
		t.Fatalf("ordering wrong:\n%s", out)
	}
}
