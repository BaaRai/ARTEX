package server

import (
	"strings"
	"testing"
)

func TestParseCapEff(t *testing.T) {
	status := "Name:\tartex\nCapInh:\t0000000000000000\nCapPrm:\t00000000a80c25fb\nCapEff:\t00000000a80c25fb\nCapBnd:\t00000000a80c25fb\n"
	eff, ok := parseCapEff(status)
	if !ok {
		t.Fatal("parseCapEff did not find CapEff")
	}
	if want := uint64(0xa80c25fb); eff != want {
		t.Fatalf("CapEff = %#x, want %#x", eff, want)
	}
	if _, ok := parseCapEff("Name:\tartex\n"); ok {
		t.Fatal("parseCapEff without a CapEff line must report not-found")
	}
}

func TestExecDropBlocked(t *testing.T) {
	full := uint64(1<<capChown | 1<<capSetgid | 1<<capSetuid)
	tests := []struct {
		name    string
		euid    int
		eff     uint64
		execUID uint32
		blocked bool
		wantSub string
	}{
		{"root server", 0, 0, 10001, false, ""},
		{"non-root with all caps", 10000, full, 10001, false, ""},
		{"non-root without caps", 10000, 0, 10001, true, "CAP_CHOWN"},
		{"non-root missing setuid only", 10000, full &^ (1 << capSetuid), 10001, true, "CAP_SETUID"},
		{"executor equals server uid (root)", 0, 0, 0, true, "never run as root"},
		{"executor uid zero from executor", 10001, full, 0, true, "never run as root"},
		{"executor equals server uid (panel)", 10000, full, 10000, true, "server's own uid"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			why := execDropBlocked(tc.euid, tc.eff, tc.execUID)
			if tc.blocked && why == "" {
				t.Fatalf("execDropBlocked(%d, %#x, %d) = \"\", want blocked", tc.euid, tc.eff, tc.execUID)
			}
			if !tc.blocked && why != "" {
				t.Fatalf("execDropBlocked(%d, %#x, %d) = %q, want allowed", tc.euid, tc.eff, tc.execUID, why)
			}
			if tc.wantSub != "" && !strings.Contains(why, tc.wantSub) {
				t.Fatalf("execDropBlocked reason %q does not contain %q", why, tc.wantSub)
			}
		})
	}
}
