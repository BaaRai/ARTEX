package server

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func runInfoHasDeny(info agent.SandboxRunInfo, kind, pattern string) bool {
	for _, r := range info.DenyRules {
		if r.Kind == kind && r.Pattern == pattern {
			return true
		}
	}
	return false
}

// TestTaskSandboxRunInfoCarriesBlockRules is the #802 regression: the sandbox
// egress policy must receive the same block rules the target gate applies,
// global and task level, or a deny rule stays bypassable by worker Bash.
func TestTaskSandboxRunInfoCarriesBlockRules(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	blockDom := "blocked-" + suffix + ".test"
	allowDom := "allowed-" + suffix + ".test"
	allowIP := "203.0.113." + strconv.Itoa(int(time.Now().UnixNano()%200)+1)

	task, err := pg.CreateTaskWithOptions("deny-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	if _, err := pg.Assets().CreateTaskInterceptRule(task.ID, "block", "domain_suffix", "*."+blockDom, "", true); err != nil {
		t.Fatalf("create task block rule: %v", err)
	}
	if _, err := pg.Assets().CreateTaskInterceptRule(task.ID, "allow", "exact_domain", allowDom, "", true); err != nil {
		t.Fatalf("create task allow rule: %v", err)
	}
	// exact_ip allow used to be dropped by the egress mapping (it matched "ip").
	allowIPPattern := "198.51.100." + strconv.Itoa(int(time.Now().UnixNano()%200)+1)
	if _, err := pg.Assets().CreateTaskInterceptRule(task.ID, "allow", "exact_ip", allowIPPattern, "", true); err != nil {
		t.Fatalf("create task allow IP rule: %v", err)
	}
	// A global rule is a block by definition (the table has no action column).
	if _, err := pg.Exec(`INSERT INTO asset_intercept_rules(kind, pattern, enabled) VALUES ('exact_ip', $1, true)`, allowIP); err != nil {
		t.Fatalf("create global block rule: %v", err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asset_intercept_rules WHERE pattern=$1`, allowIP) })

	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	for _, want := range []struct{ kind, pattern string }{
		{"domain_suffix", blockDom},
		{"exact_ip", allowIP},
	} {
		if !runInfoHasDeny(info, want.kind, want.pattern) {
			t.Errorf("DenyRules missing %s %q: %+v", want.kind, want.pattern, info.DenyRules)
		}
	}
	if !scopeHas(info.ScopeDomains, allowDom) {
		t.Errorf("allow domain %q missing from ScopeDomains=%v", allowDom, info.ScopeDomains)
	}
	if !scopeHas(info.ScopeCIDRs, allowIPPattern) {
		t.Errorf("exact_ip allow %q missing from ScopeCIDRs=%v", allowIPPattern, info.ScopeCIDRs)
	}
}

// TestTaskSandboxRunInfoRejectsInvalidBlockRule is the fail-closed regression:
// a rule the policy cannot parse must stop the run, not be dropped while the
// allowlists stay in force. exact_ip used to be the silent case.
func TestTaskSandboxRunInfoRejectsInvalidBlockRule(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := pg.CreateTaskWithOptions("deny-invalid-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	if _, err := pg.Assets().CreateTaskInterceptRule(task.ID, "block", "exact_ip", "not-an-ip", "", true); err != nil {
		t.Fatalf("create invalid block rule: %v", err)
	}
	if _, err := taskSandboxRunInfoChecked(pg, t.TempDir(), strconv.FormatInt(task.ID, 10)); err == nil {
		t.Fatal("taskSandboxRunInfoChecked accepted an invalid exact_ip block rule")
	}
}
