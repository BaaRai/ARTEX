package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const workerEgressFlag = "worker_prompt_egress_rule_v1"

func workerPromptVersions(t *testing.T, pg *db.DB, agentID int64) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM agent_prompts WHERE agent_id=$1`, agentID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The A5 reseed is additive: it appends the egress-verification rule only when
// the stored worker prompt lacks it, never replaces operator text, and is
// idempotent (setting flag + marker). It also honors an explicit opt-out.
func TestWorkerEgressPromptReseed(t *testing.T) {
	// A fresh installation seeds the default, which carries the rule.
	if seed := agent.BuiltinPromptSeeds()["worker"]; !strings.Contains(seed, agent.WorkerEgressRuleMarker) {
		t.Fatal("fresh worker prompt seed lacks the egress-verification rule")
	}
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	a, err := pg.GetAgentByKey("worker")
	if err != nil || a == nil {
		t.Fatalf("worker agent: %v", err)
	}
	var origCurrent *int64
	var maxVersion int
	if err := pg.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1`, a.ID).Scan(&origCurrent); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`SELECT COALESCE(max(version),0) FROM agent_prompts WHERE agent_id=$1`, a.ID).Scan(&maxVersion); err != nil {
		t.Fatal(err)
	}
	origFlag, origFound, origErr := pg.GetSetting(workerEgressFlag)
	if origErr != nil {
		t.Fatal(origErr)
	}
	clearFlag := func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, workerEgressFlag) }
	t.Cleanup(func() {
		// Remove only the versions this test wrote and restore the pointer.
		_, _ = pg.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1 AND version>$2`, a.ID, maxVersion)
		_, _ = pg.Exec(`UPDATE agents SET current_prompt_id=$2 WHERE id=$1`, a.ID, origCurrent)
		if origFound {
			_ = pg.SetSetting(workerEgressFlag, origFlag)
		} else {
			clearFlag()
		}
	})
	setPrompt := func(text string) {
		t.Helper()
		if _, err := pg.SavePrompt(a.ID, text, "test fixture", "test"); err != nil {
			t.Fatal(err)
		}
	}
	current := func() string {
		t.Helper()
		cur, err := pg.CurrentPrompt(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		return cur
	}

	// 1. A prompt that already carries the rule: no new version is written.
	setPrompt("custom head\n" + agent.WorkerEgressRule + "\ncustom tail")
	clearFlag()
	before := workerPromptVersions(t, pg, a.ID)
	s.reseedWorkerEgressPrompt()
	if after := workerPromptVersions(t, pg, a.ID); after != before {
		t.Fatalf("reseed wrote a version for an already-updated prompt: %d -> %d", before, after)
	}
	if v, _, _ := pg.GetSetting(workerEgressFlag); v != "true" {
		t.Fatalf("flag = %q, want true", v)
	}

	// 2. An existing default without the rule: appended, the rest kept.
	setPrompt("an old default worker prompt")
	clearFlag()
	s.reseedWorkerEgressPrompt()
	got := current()
	if !strings.HasPrefix(got, "an old default worker prompt") {
		t.Fatalf("existing text was replaced: %q", got)
	}
	if strings.Count(got, agent.WorkerEgressRuleMarker) != 1 {
		t.Fatalf("rule count = %d, want 1: %q", strings.Count(got, agent.WorkerEgressRuleMarker), got)
	}

	// 3. Repeated reseeding (flag cleared) does not duplicate.
	clearFlag()
	s.reseedWorkerEgressPrompt()
	if again := current(); again != got {
		t.Fatalf("repeated reseed changed the prompt:\n%q\n%q", got, again)
	}

	// 4. An operator-customized prompt keeps its text and gains the rule.
	setPrompt("MY CUSTOM PROMPT with special text")
	clearFlag()
	s.reseedWorkerEgressPrompt()
	if got := current(); !strings.HasPrefix(got, "MY CUSTOM PROMPT with special text") ||
		strings.Count(got, agent.WorkerEgressRuleMarker) != 1 {
		t.Fatalf("customization not preserved: %q", got)
	}

	// 5. Explicit opt-out: the prompt is untouched.
	if err := pg.SetSetting(workerEgressFlag, "skip"); err != nil {
		t.Fatal(err)
	}
	setPrompt("kept as is")
	s.reseedWorkerEgressPrompt()
	if got := current(); got != "kept as is" {
		t.Fatalf("opt-out was ignored: %q", got)
	}
}
