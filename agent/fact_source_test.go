package agent

import "testing"

// A platform observation (sandbox/proxy/MCP) has its own source so it cannot be
// recorded as target content; unknown values are still refused.
func TestNormalizeFactSourcePlatformEnvironment(t *testing.T) {
	if got, err := normalizeFactSource("platform_environment"); err != nil || got != factSourcePlatformEnv {
		t.Fatalf("normalizeFactSource(platform_environment) = %q, %v", got, err)
	}
	if _, err := normalizeFactSource("platform"); err == nil {
		t.Fatal("an unknown source must be refused")
	}
}
