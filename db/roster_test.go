package db

import (
	"context"
	"os"
	"strings"
	"testing"
)

// Needs PostgreSQL (ARTEX_PG_DSN); skips without it.
func TestSeedRosterIsIdempotent(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()

	const key = "roster_probe_agent"
	cleanup := func() { _, _ = d.ExecContext(ctx, `DELETE FROM agents WHERE key=$1`, key) }
	cleanup()
	t.Cleanup(cleanup)

	// A tools row must exist for the binding to be observable.
	if _, err := d.ExecContext(ctx, `INSERT INTO tools(key, description) VALUES ('task_brief','probe')
ON CONFLICT (key) DO NOTHING`); err != nil {
		t.Fatal(err)
	}

	spec := []RosterAgent{{
		Key: key, Name: "Probe", Description: "probe", MaxTurns: 5, RunSeconds: 60,
		Tools: []string{"task_brief"}, Skills: []string{"evidence-grade-offensive"}, Prompt: "probe prompt",
	}}

	res, err := d.SeedRoster(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Created) != 1 || len(res.Skipped) != 0 || res.PromptsAdded != 1 || res.SkillsBound != 1 {
		t.Fatalf("first run = %+v, want 1 created, 1 prompt, 1 skill", res)
	}
	if len(res.UnknownTools) != 0 {
		t.Fatalf("unknown tools: %v", res.UnknownTools)
	}

	// A second run must change nothing.
	res2, err := d.SeedRoster(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Created) != 0 || len(res2.Skipped) != 1 || res2.PromptsAdded != 0 || res2.SkillsBound != 0 {
		t.Fatalf("second run = %+v, want 0 created, 1 skipped, 0 prompts, 0 skills", res2)
	}

	var version int
	var text string
	if err := d.QueryRowContext(ctx, `
SELECT p.version, p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id
WHERE a.key=$1`, key).Scan(&version, &text); err != nil {
		t.Fatal(err)
	}
	if version != 1 || text != "probe prompt" {
		t.Fatalf("prompt = v%d %q, want v1 and the seeded text", version, text)
	}

	var bound bool
	if err := d.QueryRowContext(ctx, `SELECT agents ? $1 FROM tools WHERE key='task_brief'`, key).Scan(&bound); err != nil {
		t.Fatal(err)
	}
	if !bound {
		t.Fatal("tool binding missing after seed")
	}

	// An existing prompt must never be overwritten by a later seed.
	if _, err := d.ExecContext(ctx, `UPDATE agent_prompts SET template_text='edited by operator' WHERE agent_id=(SELECT id FROM agents WHERE key=$1)`, key); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SeedRoster(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(ctx, `SELECT template_text FROM agent_prompts WHERE agent_id=(SELECT id FROM agents WHERE key=$1)`, key).Scan(&text); err != nil {
		t.Fatal(err)
	}
	if text != "edited by operator" {
		t.Fatalf("prompt was overwritten by the seed: %q", text)
	}

	// An operator's explicit toggle-off must survive a re-seed.
	if _, err := d.ExecContext(ctx, `UPDATE agent_skill_visibility SET enabled=false WHERE skill_name='evidence-grade-offensive' AND agent_id=(SELECT id FROM agents WHERE key=$1)`, key); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SeedRoster(ctx, spec); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err := d.QueryRowContext(ctx, `SELECT enabled FROM agent_skill_visibility WHERE skill_name='evidence-grade-offensive' AND agent_id=(SELECT id FROM agents WHERE key=$1)`, key).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("the seed resurrected a skill the operator turned off")
	}
}
