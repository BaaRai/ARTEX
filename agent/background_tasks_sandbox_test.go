package agent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// The SDK injects Monitor/TaskOutput/TaskStop/TaskList into every session
// whose Options do not set DisableBackgroundTasks (agentcore.NewSession).
// Monitor runs its command as a local process of the panel host via
// tc.Tasks.Spawn: in ARTEX_SANDBOX=required mode that escapes the runner,
// the per-task egress proxy, the egress policy and the audit log, while the
// wrapped Bash tool of the very same session refuses to run anything
// locally ("no local fallback"). Every session that can reach a model must
// therefore disable background tasks while the sandbox is required.

// TestDisableBackgroundTasksTracksSandboxMode pins the switch itself: off
// with no executor or a non-required mode, on exactly in required mode.
func TestDisableBackgroundTasksTracksSandboxMode(t *testing.T) {
	SetSandboxExecutor(nil)
	if DisableBackgroundTasksInSandbox() {
		t.Fatal("background tasks must stay enabled without a sandbox executor")
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeOff})
	if DisableBackgroundTasksInSandbox() {
		t.Fatal("background tasks must stay enabled when the sandbox is off")
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	if !DisableBackgroundTasksInSandbox() {
		t.Fatal("background tasks must be disabled in required mode")
	}
}

// TestSessionSitesDisableBackgroundTasksInSandbox pins the wiring: each
// session-assembly site that can reach a model must pass the switch into
// its agentcore.Options, so removing or renaming the field assignment fails
// this test instead of silently re-enabling local background execution under
// ARTEX_SANDBOX=required. Mirrors the AST checks the server package uses to
// pin its route registrations.
func TestSessionSitesDisableBackgroundTasksInSandbox(t *testing.T) {
	sites := map[string]bool{"worker.go": false, "chat.go": false, "planner.go": false, "mainagent.go": false}
	fset := token.NewFileSet()
	for name := range sites {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || len(lit.Elts) == 0 {
				return true
			}
			sel, ok := lit.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel == nil || sel.Sel.Name != "Options" {
				return true
			}
			for _, elt := range lit.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok || key.Name != "DisableBackgroundTasks" {
					continue
				}
				if call, ok := kv.Value.(*ast.CallExpr); ok {
					if fn, ok := call.Fun.(*ast.Ident); ok && fn.Name == "DisableBackgroundTasksInSandbox" {
						sites[name] = true
					}
				}
			}
			return true
		})
	}
	for name, wired := range sites {
		if !wired {
			t.Errorf("%s: no agentcore.Options sets DisableBackgroundTasks: DisableBackgroundTasksInSandbox(); a session built here would let Monitor spawn local panel-host processes under ARTEX_SANDBOX=required", name)
		}
	}
}
