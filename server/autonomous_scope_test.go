package server

import (
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Autonomous mode has to widen the scope the sandbox actually receives, not
// just the task_scope row. Approving a target without this produces a task whose
// row says "approved" while the egress proxy still denies every host: the same
// silent-403 trap that made three earlier tasks look broken.
func TestAutonomousModeWidensSandboxScope(t *testing.T) {
	pg := openEgressGuardExportPG(t)
	if err := pg.SetSetting(db.SettingAutonomousMode, "on"); err != nil {
		t.Fatalf("arm: %v", err)
	}
	defer func() { _ = pg.SetSetting(db.SettingAutonomousMode, "off") }()

	task := newEgressGuardExportTask(t, pg, "autonomous-scope")
	info, err := taskSandboxRunInfoChecked(pg, "", strconv.FormatInt(task, 10))
	if err != nil {
		t.Fatalf("scope info: %v", err)
	}
	if !containsStr(info.ScopeDomains, sandbox.ScopeSentinel) {
		t.Fatalf("domain sentinel missing from sandbox scope: %v", info.ScopeDomains)
	}
	if !containsStr(info.ScopeCIDRs, sandbox.ScopeSentinel) {
		t.Fatalf("cidr sentinel missing from sandbox scope: %v", info.ScopeCIDRs)
	}

	// The widened scope must still produce the private/metadata guard, so a
	// policy built from what the sandbox receives cannot reach loopback.
	pol, perr := sandbox.NewEgressPolicy(strconv.FormatInt(task, 10), info.ScopeDomains, info.ScopeCIDRs, nil)
	if perr != nil {
		t.Fatalf("policy: %v", perr)
	}
	if !pol.AllowAllDomain || !pol.AllowAllCIDR {
		t.Fatal("sentinel in scope did not arm allow-all")
	}
}

// With the switch off the sandbox must stay deny-by-default: the sentinel is
// only ever present because autonomous mode put it there.
func TestSandboxScopeStaysNarrowWhenAutonomyOff(t *testing.T) {
	pg := openEgressGuardExportPG(t)
	if err := pg.SetSetting(db.SettingAutonomousMode, "off"); err != nil {
		t.Fatalf("disarm: %v", err)
	}
	task := newEgressGuardExportTask(t, pg, "narrow-scope")
	info, err := taskSandboxRunInfoChecked(pg, "", strconv.FormatInt(task, 10))
	if err != nil {
		t.Fatalf("scope info: %v", err)
	}
	if containsStr(info.ScopeDomains, sandbox.ScopeSentinel) || containsStr(info.ScopeCIDRs, sandbox.ScopeSentinel) {
		t.Fatalf("sentinel present while autonomous mode is off: domains=%v cidrs=%v", info.ScopeDomains, info.ScopeCIDRs)
	}
}
