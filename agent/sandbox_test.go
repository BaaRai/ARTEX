package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/sandbox"
)

// policyFetchTool is the sandbox layer of the agents' WebFetch, assembled as
// attachWebFetchPolicy does: the scope gate over the SDK tool with the pinned dialer.
// The target policy that wraps it is tested on its own.
func policyFetchTool(t *testing.T) actool.CoreTool {
	t.Helper()
	inner := actool.NewWebFetch(actool.WebFetchConfig{
		DialContext:        sandboxScopeDialContext(nil),
		DisableDirectRetry: true,
	})
	return &sandboxScopeWebFetchTool{CoreTool: inner}
}

// TestSandboxWebFetchBlocksNonScopeIP verifies that in ARTEX_SANDBOX=required
// mode WebFetch blocks requests to non-scope IPs (IMDS, arbitrary public IP,
// and un-scoped loopback servers) while allowing explicitly scoped targets.
func TestSandboxWebFetchBlocksNonScopeIP(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("LOCAL_CANARY_BODY"))
	}))
	t.Cleanup(srv.Close)

	host, _, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	// Empty-scope task: IMDS, 1.1.1.1, and local loopback server must ALL be blocked.
	ctxUnscoped := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-block",
		ScopeDomains: []string{"allowed.example.com"},
	})
	wf := policyFetchTool(t)

	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://1.1.1.1/",
		srv.URL + "/secret",
	} {
		raw, _ := json.Marshal(map[string]any{"url": target})
		res, callErr := wf.Call(ctxUnscoped, raw, &actool.ToolContext{})
		if callErr != nil {
			t.Fatalf("WebFetch(%s) unexpected error: %v", target, callErr)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "sandbox WebFetch blocked") {
			t.Fatalf("WebFetch(%s) should have been blocked, got isError=%v text=%q", target, res.IsError, res.Flatten())
		}
	}

	// Explicitly scoped to srv's IP/32: allowed.
	ctxScoped := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "wf-allow",
		ScopeCIDRs: []string{host + "/32"},
	})
	wfAllowed := policyFetchTool(t)
	rawOK, _ := json.Marshal(map[string]any{"url": srv.URL + "/ok"})
	resOK, err := wfAllowed.Call(ctxScoped, rawOK, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("scoped WebFetch error: %v", err)
	}
	if resOK.IsError || !strings.Contains(resOK.Flatten(), "LOCAL_CANARY_BODY") {
		t.Fatalf("expected scoped WebFetch to succeed, got isError=%v text=%q", resOK.IsError, resOK.Flatten())
	}
}

// Chat agents, triggered runs and sub-agents carry no task sandbox context: in
// required mode their Bash must fail, never fall back to running on the panel.
func TestSandboxBashWithoutTaskContextDoesNotRunLocally(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: nil})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	canary := filepath.Join(t.TempDir(), "ran-on-panel")
	bash := &sandboxBashTool{CoreTool: actool.NewBash()}
	raw, _ := json.Marshal(map[string]any{"command": "touch " + canary})
	res, err := bash.Call(context.Background(), raw, &actool.ToolContext{WorkingDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "no local fallback") {
		t.Fatalf("Bash without task context = isError %v %q, want the sandbox refusal", res.IsError, res.Flatten())
	}
	if _, statErr := os.Stat(canary); statErr == nil {
		t.Fatal("Bash ran on the panel in required mode")
	}
}
