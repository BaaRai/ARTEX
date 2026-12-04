package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// TestSsoIdpSnapshotInWorkerPrompt pins the onda 2.5 prompt-surface default:
// with the fresh-boot visibility state the worker's deferred skill index lists
// sso-idp (api-recon stays as the pre-existing control) while the planner sees
// neither (it has no seeded bindings) and auto sees nothing at all (pure
// orchestration never receives the Skill meta-tool).
func TestSsoIdpSnapshotInWorkerPrompt(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()

	// The shipped skills live with the checkout; the test CWD is always the
	// package dir (host or docker bind mount), so pin them by relative path.
	// config.SkillDir() is NOT used: it follows the test binary's location
	// (build cache under GOCACHE=/go in docker), not the checkout.
	skillDir := filepath.Join("..", "skills")
	if _, err := os.Stat(filepath.Join(skillDir, "sso-idp", "SKILL.md")); err != nil {
		t.Fatalf("shipped sso-idp skill missing under %s: %v", skillDir, err)
	}
	wireAgentAugment(pg, skillDir, nil, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })

	// Reset the three roles to the exact fresh-boot seed state (the seed map
	// binds sso-idp and api-recon to pentest/worker only), restoring each role's
	// prior visibility on the way out.
	type state struct {
		id    int64
		names []string
	}
	var states []state
	for _, key := range []string{"pentest", "worker", "planner"} {
		ag, err := pg.GetAgentByKey(key)
		if err != nil || ag == nil {
			t.Fatalf("agent %q missing: %v", key, err)
		}
		orig, _ := pg.AgentSkillNames(ag.ID)
		states = append(states, state{id: ag.ID, names: orig})
		if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for i := len(states) - 1; i >= 0; i-- {
			_ = pg.SetAgentSkillVisibility(states[i].id, states[i].names)
		}
	})
	for _, key := range []string{"pentest", "worker"} {
		ag, _ := pg.GetAgentByKey(key)
		for _, sk := range []string{"api-recon", "sso-idp"} {
			if err := pg.ToggleSkillVisibility(ag.ID, sk, true); err != nil {
				t.Fatalf("toggle %s for %s: %v", sk, key, err)
			}
		}
	}

	indexBlock := func(agentKey string) string {
		_, def, cleanup := agent.ToolAugment()(context.Background(), agentKey)
		if cleanup != nil {
			cleanup()
		}
		return def.SkillIndex
	}

	worker := indexBlock("worker")
	if !strings.Contains(worker, "sso-idp") {
		t.Errorf("worker skill index missing sso-idp:\n%s", worker)
	}
	if !strings.Contains(worker, "api-recon") {
		t.Errorf("worker skill index lost the api-recon control:\n%s", worker)
	}
	if planner := indexBlock("planner"); strings.Contains(planner, "sso-idp") || strings.Contains(planner, "api-recon") {
		t.Errorf("planner skill index must list neither bound skill:\n%s", planner)
	}
	if auto := indexBlock("auto"); strings.Contains(auto, "sso-idp") || strings.Contains(auto, "api-recon") {
		t.Errorf("auto never receives the skill index:\n%s", auto)
	}
}
