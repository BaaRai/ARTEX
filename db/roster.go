package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// RosterAgent is one worker the roster seed creates. The prompt is written once,
// as version 1: later edits belong in the UI, where they are versioned, and a
// seed must never overwrite an operator's prompt.
type RosterAgent struct {
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	MaxTurns    int      `json:"max_turns"`
	RunSeconds  int      `json:"run_seconds"`
	Tools       []string `json:"tools"`
	Skills      []string `json:"skills"`
	Prompt      string   `json:"prompt"`
}

// RosterResult reports one seed run. Skipped lists agents that already existed:
// their row, prompt and bindings are left as the operator has them.
type RosterResult struct {
	Created       []string
	Skipped       []string
	PromptsAdded  int
	BindingsAdded int
	SkillsBound   int
	UnknownTools  []string
}

// SeedRoster creates the roster idempotently. It never updates an existing
// agent: the roster seeds a new install, it does not enforce a state. A prompt
// is added only when the agent has none, and tool bindings are additive, so a
// second run is a no-op and an operator's edits survive.
func (d *DB) SeedRoster(ctx context.Context, spec []RosterAgent) (RosterResult, error) {
	var res RosterResult
	seen := map[string]bool{}
	for _, a := range spec {
		key := strings.TrimSpace(a.Key)
		if key == "" {
			return res, errors.New("roster: agent key must not be empty")
		}
		if seen[key] {
			return res, fmt.Errorf("roster: duplicate agent key %q", key)
		}
		seen[key] = true
		if strings.TrimSpace(a.Name) == "" {
			return res, fmt.Errorf("roster: agent %q has no name", key)
		}
		if strings.TrimSpace(a.Prompt) == "" {
			return res, fmt.Errorf("roster: agent %q has no prompt", key)
		}

		var id int64
		err := d.QueryRowContext(ctx, `
INSERT INTO agents(key, name, description, role, builtin, enabled, max_turns, run_seconds)
VALUES ($1, $2, NULLIF($3,''), 'worker', false, true, $4, $5)
ON CONFLICT (key) DO NOTHING
RETURNING id`, key, a.Name, a.Description, a.MaxTurns, a.RunSeconds).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if err := d.QueryRowContext(ctx, `SELECT id FROM agents WHERE key=$1`, key).Scan(&id); err != nil {
				return res, fmt.Errorf("roster: read existing agent %q: %w", key, err)
			}
			res.Skipped = append(res.Skipped, key)
		case err != nil:
			return res, fmt.Errorf("roster: create agent %q: %w", key, err)
		default:
			res.Created = append(res.Created, key)
		}

		added, err := d.ensureRosterPrompt(ctx, id, a.Prompt)
		if err != nil {
			return res, fmt.Errorf("roster: prompt for %q: %w", key, err)
		}
		if added {
			res.PromptsAdded++
		}
		if len(a.Tools) > 0 {
			if err := d.AddAgentToToolBinding(key, a.Tools); err != nil {
				return res, fmt.Errorf("roster: bind tools for %q: %w", key, err)
			}
			res.BindingsAdded += len(a.Tools)
		}
		// Skill visibility is an allow-list too (AgentSkillNames reads only enabled
		// rows), so an unbound skill is invisible to the agent. DO NOTHING keeps an
		// operator's explicit toggle-off: the row stays with enabled=false.
		for _, s := range a.Skills {
			r, err := d.ExecContext(ctx, `
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
VALUES ($1, $2, true)
ON CONFLICT (agent_id, skill_name) DO NOTHING`, id, s)
			if err != nil {
				return res, fmt.Errorf("roster: bind skill %q for %q: %w", s, key, err)
			}
			if n, err := r.RowsAffected(); err == nil && n > 0 {
				res.SkillsBound++
			}
		}
	}

	unknown, err := d.unknownToolKeys(ctx, spec)
	if err != nil {
		return res, fmt.Errorf("roster: check tool keys: %w", err)
	}
	res.UnknownTools = unknown
	return res, nil
}

// ensureRosterPrompt writes version 1 only when the agent has no prompt at all,
// then points the agent at its newest prompt when the pointer is still empty.
func (d *DB) ensureRosterPrompt(ctx context.Context, agentID int64, text string) (bool, error) {
	res, err := d.ExecContext(ctx, `
INSERT INTO agent_prompts(agent_id, version, template_text, note, updated_by)
SELECT $1, 1, $2, 'roster seed', 'artex-roster'
WHERE NOT EXISTS (SELECT 1 FROM agent_prompts WHERE agent_id=$1)`, agentID, text)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if _, err := d.ExecContext(ctx, `
UPDATE agents SET current_prompt_id=(SELECT id FROM agent_prompts WHERE agent_id=$1 ORDER BY version DESC LIMIT 1)
WHERE id=$1 AND current_prompt_id IS NULL`, agentID); err != nil {
		return false, err
	}
	return n > 0, nil
}

// unknownToolKeys lists the roster's tool keys that have no row in tools. A
// binding to a key that does not exist would silently give the agent nothing, so
// the caller reports them instead of trusting the seed.
func (d *DB) unknownToolKeys(ctx context.Context, spec []RosterAgent) ([]string, error) {
	want := map[string]bool{}
	for _, a := range spec {
		for _, k := range a.Tools {
			want[k] = true
		}
	}
	if len(want) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	rows, err := d.QueryContext(ctx, `SELECT key FROM tools WHERE key = ANY($1)`, keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		delete(want, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(want))
	for k := range want {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}
