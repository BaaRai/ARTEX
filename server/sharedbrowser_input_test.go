package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// Browser navigation must enforce the same policy as WebFetch: block rules
// layered over the scope, not the scope alone. IP targets keep the test off DNS.
func TestSandboxCheckBrowserInputAppliesDenyRules(t *testing.T) {
	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:       "1",
		ScopeDomains: []string{"example.com"},
		ScopeCIDRs:   []string{"203.0.113.0/24"},
		DenyRules:    []sandbox.DenyRule{{Kind: "cidr", Pattern: "203.0.113.66/32"}},
	})
	nav := func(u string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"url": u})
		return b
	}

	if err := sandboxCheckBrowserInput(ctx, "browser_navigate", nav("https://203.0.113.10/")); err != nil {
		t.Fatalf("in-scope URL refused: %v", err)
	}
	if err := sandboxCheckBrowserInput(ctx, "browser_navigate", nav("https://203.0.113.66/")); err == nil {
		t.Fatal("block-rule URL was allowed: deny rules are not applied to browser navigation")
	}
	if err := sandboxCheckBrowserInput(ctx, "browser_navigate", nav("https://198.51.100.1/")); err == nil {
		t.Fatal("out-of-scope URL was allowed")
	}
}
