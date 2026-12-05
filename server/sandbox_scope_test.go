package server

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

func openScopePG(t *testing.T) *db.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

// TestSandboxScopeFromTaskScope runs taskSandboxRunInfo against the real migrated
// schema. The scope query once named two columns no migration creates, failed on
// every call and the error was dropped, so the egress proxy always got an empty scope.
func TestSandboxScopeFromTaskScope(t *testing.T) {
	pg := openScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := pg.CreateTaskWithOptions("scope-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	agentDom := "agent-" + suffix + ".test"
	manualDom := "manual-" + suffix + ".test"
	autoDom := "auto-" + suffix + ".test"
	for _, r := range []struct{ kind, col, val, src string }{
		{"root_domain", "domain", agentDom, "agent"},
		{"subdomain", "domain", manualDom, "manual"},
		{"ip", "net", "203.0.113.7/32", "agent"},
		{"cidr", "net", "198.51.100.0/24", "manual"},
		// auto rows are the worker's own asset-derived scope: no egress.
		{"subdomain", "domain", autoDom, "auto"},
		{"ip", "net", "192.0.2.99/32", "auto"},
	} {
		q := `INSERT INTO task_scope(task_id,kind,` + r.col + `,source) VALUES($1,$2,$3,$4)`
		if r.col == "net" {
			q = `INSERT INTO task_scope(task_id,kind,net,source) VALUES($1,$2,$3::cidr,$4)`
		}
		if _, err := pg.Exec(q, task.ID, r.kind, r.val, r.src); err != nil {
			t.Fatalf("insert %v: %v", r, err)
		}
	}

	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	if info.ScopeErr != nil {
		t.Fatalf("ScopeErr=%v", info.ScopeErr)
	}
	for _, want := range []string{agentDom, manualDom} {
		if !scopeHas(info.ScopeDomains, want) {
			t.Fatalf("%s missing from ScopeDomains=%v", want, info.ScopeDomains)
		}
	}
	for _, want := range []string{"203.0.113.7/32", "198.51.100.0/24"} {
		if !scopeHas(info.ScopeCIDRs, want) {
			t.Fatalf("%s missing from ScopeCIDRs=%v", want, info.ScopeCIDRs)
		}
	}
	if scopeHas(info.ScopeDomains, autoDom) || scopeHas(info.ScopeCIDRs, "192.0.2.99/32") {
		t.Fatalf("auto-derived scope reached egress: %v %v", info.ScopeDomains, info.ScopeCIDRs)
	}

	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	if err := pol.CheckURL(t.Context(), "http://203.0.113.7/"); err != nil {
		t.Fatalf("in-scope address refused: %v", err)
	}
	if err := pol.CheckURL(t.Context(), "http://203.0.113.8/"); err == nil {
		t.Fatal("out-of-scope address accepted")
	}
}

// TestSandboxScopeQueryFailureDeniesEgress: when the scope cannot be read the run info
// carries the error and no scope, never an allow-all or a silently empty success.
func TestSandboxScopeQueryFailureDeniesEgress(t *testing.T) {
	pg := openScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := pg.CreateTaskWithOptions("scope-fail-"+suffix, "goal", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{{Action: "allow", Kind: "exact_domain", Pattern: "x-" + suffix + ".test", Enabled: true}},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	// A second handle that is closed: every query fails.
	broken, err := db.Open(strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")))
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	_ = broken.Close()

	info := taskSandboxRunInfo(broken, t.TempDir(), strconv.FormatInt(task.ID, 10))
	if info.ScopeErr == nil {
		t.Fatal("scope query failure was swallowed")
	}
	if len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("failed resolution carries scope: %v %v", info.ScopeDomains, info.ScopeCIDRs)
	}
}
