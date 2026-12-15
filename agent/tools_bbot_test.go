package agent

import (
	"context"
	"strings"
	"testing"
)

func bbotTestCtx(t *testing.T) context.Context {
	t.Helper()
	return WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "7",
		ScopeDomains: []string{"example.com"},
		ScopeCIDRs:   []string{"198.51.100.0/24", "2001:db8::/32"},
	})
}

func TestCheckBbotSeedsScope(t *testing.T) {
	ctx := bbotTestCtx(t)
	for _, seeds := range [][]string{
		{"example.com"},
		{"sub.example.com"},
		{"198.51.100.10"},
		{"198.51.100.0/28"},
		{"2001:db8::1"},
	} {
		if err := checkBbotSeeds(ctx, seeds); err != nil {
			t.Errorf("seeds %v rejected: %v", seeds, err)
		}
	}
	for _, seeds := range [][]string{
		{"other.example"},
		{"198.51.101.10"},
		{"198.0.0.0/8"},
		{"2001:db9::1"},
	} {
		if err := checkBbotSeeds(ctx, seeds); err == nil {
			t.Errorf("seeds %v accepted outside scope", seeds)
		}
	}
}

func TestCheckBbotSeedsNeedsTask(t *testing.T) {
	err := checkBbotSeeds(context.Background(), []string{"example.com"})
	if err == nil || !strings.Contains(err.Error(), "task context") {
		t.Fatalf("error = %v, want task context refusal", err)
	}
}

func TestSafeBbotScanName(t *testing.T) {
	if got := safeBbotScanName("passive-subdoms", "abc"); got != "passive-subdoms" {
		t.Fatalf("got %q", got)
	}
	for _, bad := range []string{"../x", "a/b", "", strings.Repeat("a", 42), "has space"} {
		if got := safeBbotScanName(bad, "abc123"); got != "scan-abc123" {
			t.Errorf("safeBbotScanName(%q) = %q", bad, got)
		}
	}
}
