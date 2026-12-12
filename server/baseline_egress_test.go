package server

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// TestAdvisoryBaselineWidensEgressWithoutWideningScope pins the two properties
// the advisory baseline must have at once, because they pull in opposite
// directions:
//
//  1. A task with no operator-approved scope must STILL warn (#830). The
//     baseline is not approved target scope, so it must not silence that
//     warning: an operator has to hear that the task can attack nothing.
//  2. That same task must nonetheless be able to READ a baseline host, which
//     is the entire point of the feature.
//
// The first property is why the baseline is a separate field on
// SandboxRunInfo rather than merged into ScopeDomains.
func TestAdvisoryBaselineWidensEgressWithoutWideningScope(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	t.Setenv("ARTEX_BASELINE_DOMAINS", "nvd.nist.gov,api.github.com")

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	compID, _, _, _, _, err := pg.Companies().CreateCompanyWithScope(
		"BaselineCo-"+suffix, "",
		[]db.ScopeInput{{Kind: "cidr", Value: "203.0.113.0/24"}},
		"test fixture",
		true,
	)
	if err != nil {
		t.Fatalf("CreateCompanyWithScope: %v", err)
	}
	// Agent-stamped company link: coverage only, grants no egress.
	task, err := pg.CreateTaskWithOptions("baseline-task-"+suffix, "goal", db.TaskCreateOptions{
		CompanyIDs:          []int64{compID},
		CompanyScopeByAgent: true,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))

	// Property 1: approved scope is empty, so the operator must still be warned.
	if len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("baseline leaked into approved scope: domains=%v cidrs=%v",
			info.ScopeDomains, info.ScopeCIDRs)
	}
	if msg := emptyEgressScopeWarning(pg, task.ID, info); msg == "" {
		t.Fatal("the advisory baseline silenced the empty-egress warning (#830)")
	}

	// Property 2: the baseline is still reachable by an egress policy.
	if got := info.EgressDomains(); len(got) == 0 {
		t.Fatal("EgressDomains dropped the baseline entirely")
	} else {
		pol, err := sandbox.NewEgressPolicy(info.TaskID, got, info.ScopeCIDRs, nil)
		if err != nil {
			t.Fatalf("NewEgressPolicy: %v", err)
		}
		if !pol.DomainAllowed("services.nvd.nist.gov") {
			t.Fatal("baseline host is not reachable by an egress policy")
		}
		// ...and it must not widen to an arbitrary host.
		if pol.DomainAllowed("evil.example") {
			t.Fatal("baseline admitted an unrelated host")
		}
	}
}

// TestAdvisoryBaselineDoesNotGrantTargetEgress proves the baseline cannot be
// used as an attack scope: an approved target task still cannot reach a host
// outside its scope plus the baseline, and the baseline entry itself does not
// appear in ScopeDomains (so the operator-facing scope view stays accurate).
func TestAdvisoryBaselineDoesNotGrantTargetEgress(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	t.Setenv("ARTEX_BASELINE_DOMAINS", "nvd.nist.gov")

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := pg.CreateTaskWithOptions("baseline-target-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if _, err := pg.Assets().AddOperatorScope(task.ID, "root_domain", "capslock.id", ""); err != nil {
		t.Fatalf("AddOperatorScope: %v", err)
	}

	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	if len(info.ScopeDomains) != 1 || info.ScopeDomains[0] != "capslock.id" {
		t.Fatalf("ScopeDomains = %v, want exactly [capslock.id] (baseline must not merge in)",
			info.ScopeDomains)
	}
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.EgressDomains(), info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	if !pol.DomainAllowed("capslock.id") {
		t.Fatal("approved target lost")
	}
	if !pol.DomainAllowed("nvd.nist.gov") {
		t.Fatal("baseline host not admitted")
	}
	if pol.DomainAllowed("patchstack.com") {
		t.Fatal("a host outside scope and baseline was admitted")
	}
}
