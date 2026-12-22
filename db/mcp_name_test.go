package db

import (
	"strings"
	"testing"
)

// The panel must reject a name the runner would later refuse when it builds the
// MCP container (sandbox/mcp.go mcpNameRE).
func TestValidateMCPServerName(t *testing.T) {
	for _, ok := range []string{"browser", "ScopeSentry", "nmap-mcp", "a_b-1"} {
		if err := ValidateMCPServerName(ok); err != nil {
			t.Errorf("ValidateMCPServerName(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "has space", "dot.name", "sla/sh", "ü", strings.Repeat("a", 65)} {
		if err := ValidateMCPServerName(bad); err == nil {
			t.Errorf("ValidateMCPServerName(%q) = nil, want an error", bad)
		}
	}
}
