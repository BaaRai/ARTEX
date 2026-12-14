package server

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// Audit I3/I4: retention is owned by the panel now, not by a session
// automation. PruneOnce must delete exactly the past-due llm_records of
// finished or taskless calls, decided intercept rows and stale transcripts —
// and leave fresh/live-task/pending twins untouched (idempotent policy, second
// run deletes nothing).
func TestRetentionPruneOnce(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx := context.Background()
	data := t.TempDir()
	trDir := filepath.Join(data, "transcripts")
	if err := os.MkdirAll(trDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(trDir, "conv-900.jsonl")
	fresh := filepath.Join(trDir, "conv-901.jsonl")
	// Agent transcripts share the directory: resumeSession reloads exp<N>-main,
	// so only conversation transcripts are pruned, however old the others are.
	agentFiles := []string{
		filepath.Join(trDir, "exp7-main.jsonl"),
		filepath.Join(trDir, "exp7-main-s2.jsonl"),
		filepath.Join(trDir, "exp7-planner.jsonl"),
	}
	for _, f := range append([]string{stale, fresh}, agentFiles...) {
		if err := os.WriteFile(f, []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().AddDate(0, 0, -120)
	for _, f := range append([]string{stale}, agentFiles...) {
		if err := os.Chtimes(f, old, old); err != nil {
			t.Fatal(err)
		}
	}

	// llm_records: the recorder always writes bodies, so old rows WITH payload
	// are what the window must free — taskless (prune), metadata-only (prune),
	// done task (prune), live task (keep, like its activity), fresh (keep).
	taskOf := func(status string) string {
		t.Helper()
		var id int64
		if err := m.pg.QueryRowContext(ctx, `WITH e AS (INSERT INTO explorations(goal) VALUES ('llm retention') RETURNING id)
INSERT INTO tasks(name, description, goal, exploration_id, status, paused) SELECT 'llm-ret', 'r', 'r', e.id, $1, true FROM e RETURNING id`, status).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
		return strconv.FormatInt(id, 10)
	}
	liveTask, doneTask := taskOf("created"), taskOf("done")
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts, request_body, response_body) VALUES (NOW() - INTERVAL '30 days', '{}', '{"text":"old"}')`)
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts) VALUES (NOW() - INTERVAL '30 days')`)
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts, task_id, response_body) VALUES (NOW() - INTERVAL '30 days', $1, 'done-task')`, doneTask)
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts, task_id, raw_request) VALUES (NOW() - INTERVAL '30 days', $1, 'live-task')`, liveTask)
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts, response_body) VALUES (NOW(), 'fresh')`)
	// intercept_pending: old decided (prune), old pending (keep), fresh decided (keep).
	mustExec(t, ctx, m, `INSERT INTO intercept_pending(tool_name, status, created_at) VALUES ('t','allowed', NOW() - INTERVAL '60 days')`)
	mustExec(t, ctx, m, `INSERT INTO intercept_pending(tool_name, status, created_at) VALUES ('t','pending', NOW() - INTERVAL '60 days')`)
	mustExec(t, ctx, m, `INSERT INTO intercept_pending(tool_name, status, created_at) VALUES ('t','denied', NOW())`)

	t.Setenv("ARTEX_RETENTION_LLM_DAYS", "14")
	t.Setenv("ARTEX_RETENTION_INTERCEPT_DAYS", "30")
	t.Setenv("ARTEX_RETENTION_TRANSCRIPT_DAYS", "90")
	r := newRetention(m.pg, data)

	out, err := r.PruneOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if out["llm_records"] != 3 || out["intercept_pending"] != 1 || out["transcripts"] != 1 {
		t.Fatalf("unexpected prune counts: %#v", out)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale transcript survived: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh transcript removed: %v", err)
	}
	for _, f := range agentFiles {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("agent transcript %s removed: %v", filepath.Base(f), err)
		}
	}
	var oldRows, live, freshRow int
	if err := m.pg.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE ts < NOW() - INTERVAL '20 days'),
       count(*) FILTER (WHERE raw_request = 'live-task'), count(*) FILTER (WHERE response_body = 'fresh') FROM llm_records`).Scan(&oldRows, &live, &freshRow); err != nil {
		t.Fatal(err)
	}
	if oldRows != 1 || live != 1 || freshRow != 1 {
		t.Fatalf("llm_records after prune: old=%d (want only the live task's) live=%d fresh=%d", oldRows, live, freshRow)
	}

	// Second run: idempotent — nothing left to delete.
	out2, err := r.PruneOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if out2["llm_records"] != 0 || out2["intercept_pending"] != 0 || out2["transcripts"] != 0 {
		t.Fatalf("second prune was not a no-op: %#v", out2)
	}
}

func mustExec(t *testing.T, ctx context.Context, m *Manager, q string, args ...any) {
	t.Helper()
	if _, err := m.pg.ExecContext(ctx, q, args...); err != nil {
		t.Fatal(err)
	}
}

// Boot semantics: Run prunes once immediately (a host that was down across a
// window converges without waiting an interval) and a zero interval disables
// only the ticker, not the boot pass.
func TestRetentionBootPruneRunsOnceAndStopsOnZeroInterval(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx := context.Background()
	data := t.TempDir()
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts) VALUES (NOW() - INTERVAL '30 days')`)
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts, raw_request) VALUES (NOW(), 'boot-fresh-marker')`)

	t.Setenv("ARTEX_RETENTION_INTERVAL_HOURS", "0") // ticker off; boot prune stays
	r := newRetention(m.pg, data)
	done := make(chan struct{})
	go func() { r.Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run with interval 0 must return after the boot prune")
	}
	var old int
	// Scoped to rows without raw_request: a live task's old row (the sibling
	// prune test's kind) must survive pruning, and shared-DB residue must not
	// leak into this assertion.
	if err := m.pg.QueryRowContext(ctx, `SELECT count(*) FROM llm_records WHERE ts < NOW() - INTERVAL '20 days' AND raw_request IS NULL`).Scan(&old); err != nil {
		t.Fatal(err)
	}
	if old != 0 {
		t.Fatalf("boot prune deleted nothing (old rows left: %d)", old)
	}
	var fresh int
	if err := m.pg.QueryRowContext(ctx, `SELECT count(*) FROM llm_records WHERE raw_request = 'boot-fresh-marker'`).Scan(&fresh); err != nil {
		t.Fatal(err)
	}
	if fresh != 1 {
		t.Fatalf("boot prune ate the fresh row: %d", fresh)
	}
}

// Onda 13 — the knob parser is the only thing between a typo in the compose
// environment and a silently disabled retention source (or a ticker that never
// fires). Pinned: valid numbers pass through, 0 stays 0 (boot prune, no tick),
// and garbage/negative/blank fall back to the documented default.
func TestEnvRetentionIntKnob(t *testing.T) {
	const key = "ARTEX_RETENTION_INTERVAL_HOURS_TESTKNOB"
	if got := envRetentionInt(key, 24); got != 24 {
		t.Errorf("unset knob = %d, want the default 24", got)
	}
	for _, c := range []struct {
		val  string
		want int
	}{
		{"0", 0}, {"24", 24}, {"720", 720},
		{"-5", 24}, {"abc", 24}, {"", 24}, {" 12 ", 24}, {"12.5", 24},
	} {
		t.Setenv(key, c.val)
		if got := envRetentionInt(key, 24); got != c.want {
			t.Errorf("envRetentionInt(%q) = %d, want %d", c.val, got, c.want)
		}
	}
}

// Audit A2 (2026-12-07): as quatro tabelas que cresciam sem teto agora têm
// janela por tabela. Provas: linha velha poda, fresca sobrevive, segunda
// passada é no-op — e a poda de side_question_sessions é life-cycle aware:
// sessão de task viva (status ≠ done/timeout) sobrevive por mais velha que
// seja, porque é memória de trabalho de uma run que pode retomar.
// As contagens do mapa não são cravadas de propósito: o banco é partilhado
// entre testes do pacote e resíduos de outras suítes não são desta semeadura.
func TestRetentionPruneOnceA2Tables(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx := context.Background()

	seedID := func(q string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := m.pg.QueryRowContext(ctx, q, args...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	expID := seedID(`INSERT INTO explorations(goal) VALUES ('a2 fixture') RETURNING id`)
	convID := seedID(`INSERT INTO conversations(agent_key) VALUES ('a2-fixture') RETURNING id`)
	// tasks_exploration_id_key é UNIQUE: cada task precisa da própria exploração.
	// O CHECK de side_question_sessions exige um dos dois formatos: task-scoped
	// (task_id E exploration_id preenchidos, conversation_id NULL) ou
	// conversation-scoped (só conversation_id).
	expDone := seedID(`INSERT INTO explorations(goal) VALUES ('a2 done task') RETURNING id`)
	doneTask := seedID(`INSERT INTO tasks(name, description, goal, exploration_id, status) VALUES ('a2-done', 'a2', 'a2', $1, 'done') RETURNING id`, expDone)
	expAlive := seedID(`INSERT INTO explorations(goal) VALUES ('a2 alive task') RETURNING id`)
	aliveTask := seedID(`INSERT INTO tasks(name, description, goal, exploration_id, status, paused) VALUES ('a2-alive', 'a2', 'a2', $1, 'created', true) RETURNING id`, expAlive)

	mustExec(t, ctx, m, `INSERT INTO activity(exploration_id, summary, created_at) VALUES ($1, 'a2-act-old', NOW() - INTERVAL '60 days')`, expID)
	mustExec(t, ctx, m, `INSERT INTO activity(exploration_id, summary, created_at) VALUES ($1, 'a2-act-fresh', NOW())`, expID)
	// Activity is lifecycle-aware like side questions: prove_goal re-checks a
	// fact's provenance_activity_id, so a live task's old rows must survive.
	mustExec(t, ctx, m, `INSERT INTO activity(exploration_id, summary, created_at) VALUES ($1, 'a2-act-alive-old', NOW() - INTERVAL '60 days')`, expAlive)
	mustExec(t, ctx, m, `INSERT INTO activity(exploration_id, summary, created_at) VALUES ($1, 'a2-act-done-old', NOW() - INTERVAL '60 days')`, expDone)
	mustExec(t, ctx, m, `INSERT INTO conversation_activities(conversation_id, summary, created_at) VALUES ($1, 'a2-ca-old', NOW() - INTERVAL '60 days')`, convID)
	mustExec(t, ctx, m, `INSERT INTO conversation_activities(conversation_id, summary, created_at) VALUES ($1, 'a2-ca-fresh', NOW())`, convID)
	mustExec(t, ctx, m, `INSERT INTO decision_ledger(pending_id, status, reason, created_at) VALUES (1, 'allowed', 'a2-ledger-old', NOW() - INTERVAL '60 days')`)
	mustExec(t, ctx, m, `INSERT INTO decision_ledger(pending_id, status, reason, created_at) VALUES (1, 'allowed', 'a2-ledger-fresh', NOW())`)
	// side_question_sessions: velha+task terminal (poda), velha+task viva (fica),
	// velha sem task (poda), fresca+task terminal (fica). A request cascata junto
	// da sessão podada (FK ON DELETE CASCADE).
	mustExec(t, ctx, m, `INSERT INTO side_question_sessions(session_key, run_id, version, snapshot, task_id, exploration_id, created_at) VALUES ('a2-sq-done-old', 1, 1, '{}'::jsonb, $1, $2, NOW() - INTERVAL '60 days')`, doneTask, expDone)
	mustExec(t, ctx, m, `INSERT INTO side_question_requests(id, session_key, generation, client_id, question, status, model, snapshot_at, created_at) VALUES ('a2-req-cascade', 'a2-sq-done-old', 0, 'c1', 'q', 'running', '{}'::jsonb, NOW(), NOW() - INTERVAL '60 days')`)
	// Pruning ages a session from its last use, not its first question: an old
	// session that was asked something yesterday is still in use.
	mustExec(t, ctx, m, `INSERT INTO side_question_sessions(session_key, run_id, version, snapshot, conversation_id, created_at) VALUES ('a2-sq-used-old', 1, 1, '{}'::jsonb, $1, NOW() - INTERVAL '60 days')`, convID)
	mustExec(t, ctx, m, `INSERT INTO side_question_requests(id, session_key, generation, client_id, question, status, model, snapshot_at, created_at) VALUES ('a2-req-recent', 'a2-sq-used-old', 0, 'c1', 'q', 'running', '{}'::jsonb, NOW(), NOW() - INTERVAL '1 day')`)
	mustExec(t, ctx, m, `INSERT INTO side_question_sessions(session_key, run_id, version, snapshot, task_id, exploration_id, created_at) VALUES ('a2-sq-alive-old', 1, 1, '{}'::jsonb, $1, $2, NOW() - INTERVAL '60 days')`, aliveTask, expAlive)
	mustExec(t, ctx, m, `INSERT INTO side_question_sessions(session_key, run_id, version, snapshot, conversation_id, created_at) VALUES ('a2-sq-notask-old', 1, 1, '{}'::jsonb, $1, NOW() - INTERVAL '60 days')`, convID)
	mustExec(t, ctx, m, `INSERT INTO side_question_sessions(session_key, run_id, version, snapshot, task_id, exploration_id, created_at) VALUES ('a2-sq-done-fresh', 1, 1, '{}'::jsonb, $1, $2, NOW())`, doneTask, expDone)

	t.Setenv("ARTEX_RETENTION_ACTIVITY_DAYS", "30")
	t.Setenv("ARTEX_RETENTION_CONVERSATION_ACTIVITIES_DAYS", "30")
	t.Setenv("ARTEX_RETENTION_DECISION_LEDGER_DAYS", "45")
	t.Setenv("ARTEX_RETENTION_SIDE_QUESTION_DAYS", "45")
	r := newRetention(m.pg, t.TempDir())

	out, err := r.PruneOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"activity", "conversation_activities", "decision_ledger", "side_question_sessions"} {
		if _, ok := out[k]; !ok {
			t.Fatalf("prune output missing key %q: %#v", k, out)
		}
	}

	countWhere := func(table, where string, args ...any) int {
		t.Helper()
		var n int
		q := `SELECT count(*) FROM ` + table + ` WHERE ` + where
		if err := m.pg.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := countWhere(`activity`, `summary IN ('a2-act-old','a2-act-fresh')`); n != 1 {
		t.Fatalf("activity markers: want only the fresh row left, got %d", n)
	}
	if countWhere(`activity`, `summary = 'a2-act-old'`) != 0 {
		t.Fatal("old activity survived the 30-day window")
	}
	if countWhere(`activity`, `summary = 'a2-act-alive-old'`) != 1 {
		t.Fatal("old activity of a paused (alive) task was pruned — prove_goal provenance lost")
	}
	if countWhere(`activity`, `summary = 'a2-act-done-old'`) != 0 {
		t.Fatal("old activity of a done task survived the 30-day window")
	}
	if countWhere(`conversation_activities`, `summary = 'a2-ca-old'`) != 0 {
		t.Fatal("old conversation_activities survived the 30-day window")
	}
	if countWhere(`conversation_activities`, `summary = 'a2-ca-fresh'`) != 1 {
		t.Fatal("fresh conversation_activities was pruned")
	}
	if countWhere(`decision_ledger`, `reason = 'a2-ledger-old'`) != 0 {
		t.Fatal("old decision_ledger row survived the 45-day window")
	}
	if countWhere(`decision_ledger`, `reason = 'a2-ledger-fresh'`) != 1 {
		t.Fatal("fresh decision_ledger row was pruned")
	}
	if countWhere(`side_question_sessions`, `session_key = 'a2-sq-alive-old'`) != 1 {
		t.Fatal("side question of a paused (alive) task was pruned — working memory lost")
	}
	if countWhere(`side_question_sessions`, `session_key = 'a2-sq-done-old'`) != 0 {
		t.Fatal("side question of a done task survived the 45-day window")
	}
	if countWhere(`side_question_requests`, `session_key = 'a2-sq-done-old'`) != 0 {
		t.Fatal("requests of a pruned session did not cascade")
	}
	if countWhere(`side_question_sessions`, `session_key = 'a2-sq-notask-old'`) != 0 {
		t.Fatal("old conversation-scoped side question survived")
	}
	if countWhere(`side_question_sessions`, `session_key = 'a2-sq-used-old'`) != 1 {
		t.Fatal("side question asked yesterday was pruned by its first question's age")
	}
	if countWhere(`side_question_sessions`, `session_key = 'a2-sq-done-fresh'`) != 1 {
		t.Fatal("fresh side question of a done task was pruned")
	}

	// Segunda passada: no-op (as marcas sobreviventes continuam as mesmas).
	before := countWhere(`side_question_sessions`, `session_key LIKE 'a2-sq-%'`)
	if _, err := r.PruneOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if after := countWhere(`side_question_sessions`, `session_key LIKE 'a2-sq-%'`); after != before {
		t.Fatalf("second prune was not a no-op: before=%d after=%d", before, after)
	}
}
