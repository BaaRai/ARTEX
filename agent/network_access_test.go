package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type networkScopeRecorder struct {
	rows []db.TaskScope
	err  error
}

func TestNetworkAccessDeniedDoesNotCreateApprovalRequest(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	rules := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.invalid"}}
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"blocked.invalid"}, NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return rules, nil }})
	store := &networkScopeRecorder{}
	for _, host := range []string{"blocked.invalid", "BLOCKED.INVALID."} {
		in, _ := json.Marshal(map[string]string{"host": host, "reason": "operator task"})
		result, err := declareNetworkAccess(ctx, 7, store, in)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"denied"`) {
			t.Fatalf("%s: %v %s", host, err, result.Flatten())
		}
	}
	if len(store.rows) != 0 {
		t.Fatal("blocked destination created an approval request")
	}
	// An operator policy change, not a repeated declaration, permits access.
	rules = nil
	result, err := declareNetworkAccess(ctx, 7, store, []byte(`{"host":"blocked.invalid","reason":"operator task"}`))
	if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"in_scope"`) || len(store.rows) != 0 {
		t.Fatalf("updated policy: %v %s", err, result.Flatten())
	}
}

func (s *networkScopeRecorder) AddAgentScope(id int64, kind, value, reason, source string) (db.TaskScope, error) {
	r := db.TaskScope{TaskID: id, Kind: kind, Domain: value, Reason: reason, Source: source}
	s.rows = append(s.rows, r)
	return r, s.err
}

func TestNetworkAccessIntentAndAuthority(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	approved := []string{"example.invalid"}
	var refreshErr error
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return nil, nil }, RefreshScope: func(context.Context) ([]string, []string, error) {
		return approved, []string{"198.51.100.0/24"}, refreshErr
	}})
	store := &networkScopeRecorder{}
	for _, host := range []string{"example.invalid", "api.example.invalid", "198.51.100.7"} {
		input, _ := json.Marshal(map[string]string{"host": host, "reason": "operator task"})
		result, err := declareNetworkAccess(ctx, 7, store, input)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"in_scope"`) {
			t.Fatalf("%s: %+v %v", host, result, err)
		}
	}
	if len(store.rows) != 0 {
		t.Fatal("already-approved intent changed scope")
	}
	input := []byte(`{"host":"other.invalid","reason":"operator task"}`)
	result, _ := declareNetworkAccess(ctx, 7, store, input)
	if result.IsError || !strings.Contains(result.Flatten(), `"status":"approval_pending"`) || !strings.Contains(result.Flatten(), "do not retry") {
		t.Fatal(result.Flatten())
	}
	if len(store.rows) != 1 || store.rows[0].ApprovedByOperator || store.rows[0].TaskID != 7 {
		t.Fatalf("bad request: %+v", store.rows)
	}
	// Only a trusted policy update can change the next result.
	approved = append(approved, "other.invalid")
	result, _ = declareNetworkAccess(ctx, 7, store, input)
	if result.IsError || !strings.Contains(result.Flatten(), `"status":"in_scope"`) {
		t.Fatal(result.Flatten())
	}
	refreshErr = errors.New("store offline")
	result, _ = declareNetworkAccess(ctx, 7, store, input)
	if !result.IsError || !strings.Contains(result.Flatten(), "NETWORK_POLICY_UNAVAILABLE") {
		t.Fatal("used stale grant", result.Flatten())
	}
}

func TestNetworkAccessRejectsForgedIdentityAndBroadInputs(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return nil, nil }})
	store := &networkScopeRecorder{}
	for _, in := range []string{
		`{"host":"example.invalid","reason":"task","task_id":8}`,
		`{"host":"example.invalid","reason":"task","approved":true}`,
		`{"host":"https://example.invalid/a","reason":"task"}`,
		`{"host":"example.invalid:443","reason":"task"}`,
		`{"host":"*.example.invalid","reason":"task"}`,
		`{"host":"198.51.100.0/24","reason":"task"}`,
		`{"host":"example.invalid","reason":""}`,
		`{"host":"example.invalid","reason":"task"} {}`,
	} {
		res, _ := declareNetworkAccess(ctx, 7, store, []byte(in))
		if !res.IsError {
			t.Fatal("accepted", in, res.Flatten())
		}
	}
	res, _ := declareNetworkAccess(ctx, 8, store, []byte(`{"host":"example.invalid","reason":"task"}`))
	if !res.IsError || len(store.rows) != 0 {
		t.Fatal("cross-task request persisted")
	}
	res, _ = declareNetworkAccess(ctx, 7, nil, []byte(`{"host":"example.invalid","reason":"task"}`))
	if !res.IsError || strings.Contains(res.Flatten(), "approval_pending") {
		t.Fatal("fake pending approval")
	}
}

func TestNetworkAccessUnavailablePolicyDoesNotRequest(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	store := &networkScopeRecorder{}
	input := []byte(`{"host":"example.invalid","reason":"operator task"}`)
	for _, info := range []SandboxRunInfo{
		{TaskID: "7"},
		{TaskID: "7", ScopeDomains: []string{"example.invalid"}, NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return nil, errors.New("offline") }},
	} {
		res, _ := declareNetworkAccess(WithSandboxRunInfo(t.Context(), info), 7, store, input)
		if !res.IsError || !strings.Contains(res.Flatten(), "NETWORK_POLICY_UNAVAILABLE") {
			t.Fatal(res.Flatten())
		}
	}
	SetSandboxExecutor(nil)
	res, _ := declareNetworkAccess(t.Context(), 7, store, input)
	if !res.IsError || len(store.rows) != 0 {
		t.Fatal("unavailable policy created request", res.Flatten())
	}
}

// Upstream retests use ResolveScope; task contexts can carry both callbacks.
// Neither path may lose refreshes or fall back after a checked refresh fails.
func TestNetworkScopeRefreshKeepsUpstreamResolver(t *testing.T) {
	for _, checked := range []bool{false, true} {
		t.Run(fmt.Sprint(checked), func(t *testing.T) {
			cidrs := []string{"198.51.100.7"}
			var readErr error
			info := SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"198.51.100.8"}, ResolveScope: func() ([]string, []string) { return nil, cidrs }}
			if checked {
				info.RefreshScope = func(context.Context) ([]string, []string, error) { return nil, cidrs, readErr }
			}
			ctx := WithSandboxRunInfo(t.Context(), info)
			policy := SandboxEgressPolicy(ctx)
			for _, current := range []string{"198.51.100.7", "198.51.100.9"} {
				cidrs = []string{current}
				fresh, err := CurrentSandboxRunInfo(ctx)
				if err != nil || len(fresh.ScopeCIDRs) != 1 || fresh.ScopeCIDRs[0] != current {
					t.Fatalf("refresh: %+v %v", fresh, err)
				}
				if _, err := policy.ResolveAndCheck(ctx, current); err != nil {
					t.Fatal(err)
				}
				if _, err := policy.ResolveAndCheck(ctx, "198.51.100.8"); err == nil {
					t.Fatal("used stale scope")
				}
			}
			if checked {
				readErr = errors.New("store unavailable")
				if _, ok := ResolveSandboxRunInfo(ctx); ok {
					t.Fatal("legacy wrapper hid refresh failure")
				}
				if _, err := policy.ResolveAndCheck(ctx, cidrs[0]); err == nil {
					t.Fatal("fell back to unchecked resolver")
				}
			}
		})
	}
}
