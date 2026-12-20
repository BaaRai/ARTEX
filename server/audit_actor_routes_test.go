package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// actorRoutes signs in as ARTEX on fixture f and returns a caller that sends a
// request through the production handler chain for the given routes, plus the
// actor suffix every line those requests log ends with.
func actorRoutes(t *testing.T, f *principalFixture, routes map[string]http.HandlerFunc) (call func(method, path, body string) *httptest.ResponseRecorder, actor string, secrets []string) {
	t.Helper()
	now := time.Now()
	jti := f.session(t, f.artex, now.Add(time.Hour))
	tok := signed(t, f.s.jwtKey, claimsFor(f.artex.Username, jti, 3, now, now.Add(time.Hour)))
	mux := newAPIMux()
	for pattern, h := range routes {
		f.s.handle(mux, pattern, perm.Authenticated, h)
	}
	h := f.s.handlerFor(mux)
	call = func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	actor = fmt.Sprintf(" actor=user actor_user_id=1 actor_username=ARTEX actor_session=%s actor_method=password actor_ip=192.0.2.1", sessionTag(jti))
	return call, actor, []string{jti, tok}
}

// interceptActorFixture is a principal fixture whose server has a PostgreSQL
// manager, for the intercept rule handlers.
func interceptActorFixture(t *testing.T) *principalFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	f := memPrincipalFixture(t)
	f.s.m = m
	return f
}

func assertLogOmits(t *testing.T, buf *lockedBuffer, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(buf.String(), secret) {
			t.Fatalf("log carries %q:\n%s", secret, buf.String())
		}
	}
}

// POST /api/intercept/rules logs the created rule with its name, a digest of
// the pattern and the signed-in user.
func TestInterceptRuleCreateLogsActor(t *testing.T) {
	f := interceptActorFixture(t)
	call, actor, secrets := actorRoutes(t, f, map[string]http.HandlerFunc{"POST /api/intercept/rules": f.s.interceptCreateRule})
	const pattern = "actor-audit-create-pattern-91be"
	buf := captureSlog(t)
	w := call("POST", "/api/intercept/rules", `{"name":"actor audit create","enabled":true,"priority":5,"match_target":"tool_input","match_type":"string","pattern":"`+pattern+`","action":"deny","timeout_seconds":60,"timeout_action":"deny"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("create status %d body=%s", w.Code, w.Body.String())
	}
	var rule db.InterceptRule
	if err := json.Unmarshal(w.Body.Bytes(), &rule); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.s.m.pg.DeleteInterceptRule(rule.ID) })
	line := logLineWith(t, buf, `msg="[intercept] rule created"`)
	want := fmt.Sprintf(` rule_id=%d name="actor audit create" action=deny enabled=true pattern_sha256=%s`, rule.ID, patternDigest(pattern)) + actor
	if !strings.HasSuffix(line, want) {
		t.Fatalf("create log line:\n%s\nwant suffix:\n%s", line, want)
	}
	assertLogOmits(t, buf, append(secrets, pattern)...)
}

// DELETE /api/intercept/rules/{id} names the rule it deleted (read before the
// delete). A second delete of the same id changed nothing and says not_found.
func TestInterceptRuleDeleteLogsActor(t *testing.T) {
	f := interceptActorFixture(t)
	call, actor, secrets := actorRoutes(t, f, map[string]http.HandlerFunc{
		"DELETE /api/intercept/rules/{id}":      f.s.interceptDeleteRule,
		"POST /api/intercept/rules/{id}/toggle": f.s.interceptToggleRule,
	})
	const pattern = "actor-audit-delete-pattern-5e02"
	rule, err := f.s.m.pg.CreateInterceptRule("actor audit delete", "tool_input", "string", pattern, "ask", "", 0, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.s.m.pg.DeleteInterceptRule(rule.ID) })
	path := fmt.Sprintf("/api/intercept/rules/%d", rule.ID)
	buf := captureSlog(t)

	if w := call("DELETE", path, ""); w.Code != http.StatusOK {
		t.Fatalf("delete status %d body=%s", w.Code, w.Body.String())
	}
	line := logLineWith(t, buf, `msg="[intercept] rule deleted"`, " name=")
	want := fmt.Sprintf(` rule_id=%d name="actor audit delete" action=ask enabled=true pattern_sha256=%s`, rule.ID, patternDigest(pattern)) + actor
	if !strings.HasSuffix(line, want) {
		t.Fatalf("delete log line:\n%s\nwant suffix:\n%s", line, want)
	}

	// Negative twin: the id no longer exists.
	if w := call("DELETE", path, ""); w.Code != http.StatusOK {
		t.Fatalf("second delete status %d body=%s", w.Code, w.Body.String())
	}
	line = logLineWith(t, buf, `msg="[intercept] rule deleted"`, " not_found=true")
	if want := fmt.Sprintf(` rule_id=%d not_found=true`, rule.ID) + actor; !strings.HasSuffix(line, want) {
		t.Fatalf("missing-rule delete line:\n%s\nwant suffix:\n%s", line, want)
	}
	if w := call("POST", path+"/toggle", `{"enabled":true}`); w.Code != http.StatusOK {
		t.Fatalf("toggle status %d body=%s", w.Code, w.Body.String())
	}
	line = logLineWith(t, buf, `msg="[intercept] rule toggled"`)
	if want := fmt.Sprintf(` rule_id=%d not_found=true`, rule.ID) + actor; !strings.HasSuffix(line, want) {
		t.Fatalf("missing-rule toggle line:\n%s\nwant suffix:\n%s", line, want)
	}
	assertLogOmits(t, buf, append(secrets, pattern)...)
}

// POST /api/intercept/pending/{id}/always-allow creates an enabled global
// allow rule: it is logged like any other rule creation. Its generated name
// embeds the argv prefix, so the name is logged as a digest too.
func TestInterceptAlwaysAllowLogsActor(t *testing.T) {
	f := interceptActorFixture(t)
	call, actor, secrets := actorRoutes(t, f, map[string]http.HandlerFunc{"POST /api/intercept/pending/{id}/always-allow": f.s.interceptAlwaysAllow})
	pg := f.s.m.pg
	const scope = "actor-audit-always-allow"
	input, _ := json.Marshal(map[string]string{"command": "actorauditctl show widgets --all"})
	pid, err := pg.CreateInterceptPending(0, 0, scope, "test", "Bash", input, "ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })
	buf := captureSlog(t)
	w := call("POST", fmt.Sprintf("/api/intercept/pending/%d/always-allow", pid), "")
	if w.Code != http.StatusOK {
		t.Fatalf("always-allow status %d body=%s", w.Code, w.Body.String())
	}
	var got struct {
		Rule    db.InterceptRule `json:"rule"`
		Created bool             `json:"created"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteInterceptRule(got.Rule.ID) })
	// ArgvPrefix keeps only the program name of this command.
	const name, pattern = "always-allow: actorauditctl", `["actorauditctl"]`
	if !got.Created || got.Rule.Name != name || got.Rule.Pattern != pattern {
		t.Fatalf("always-allow rule = %+v created=%v", got.Rule, got.Created)
	}
	line := logLineWith(t, buf, `msg="[intercept] rule created"`)
	want := fmt.Sprintf(` rule_id=%d name_sha256=%s action=allow enabled=true pattern_sha256=%s`, got.Rule.ID, patternDigest(name), patternDigest(pattern)) + actor
	if !strings.HasSuffix(line, want) {
		t.Fatalf("always-allow log line:\n%s\nwant suffix:\n%s", line, want)
	}
	assertLogOmits(t, buf, append(secrets, "actorauditctl")...)
}

func TestRuleNameEmbedsPattern(t *testing.T) {
	for _, c := range []struct {
		rule db.InterceptRule
		want bool
	}{
		{db.InterceptRule{Name: "always-allow: gh pr list", MatchType: "argv", Pattern: `["gh","pr","list"]`}, true},
		{db.InterceptRule{Name: "block secret.example.test", MatchType: "string", Pattern: "secret.example.test"}, true},
		// Positive twins: a name that does not carry the pattern is logged as is.
		{db.InterceptRule{Name: "github read-only", MatchType: "argv", Pattern: `["gh","pr","list"]`}, false},
		{db.InterceptRule{Name: "block the lab host", MatchType: "string", Pattern: "secret.example.test"}, false},
		{db.InterceptRule{Name: "empty pattern", MatchType: "string", Pattern: ""}, false},
	} {
		if got := ruleNameEmbedsPattern(&c.rule); got != c.want {
			t.Errorf("ruleNameEmbedsPattern(%q, %q) = %v, want %v", c.rule.Name, c.rule.Pattern, got, c.want)
		}
	}
}

// POST /api/tasks/control/batch logs each change with source=user_batch.
func TestTaskControlBatchLogsActor(t *testing.T) {
	f, newTask := actorControlServer(t)
	call, actor, secrets := actorRoutes(t, f, map[string]http.HandlerFunc{"POST /api/tasks/control/batch": f.s.controlTasksBatch})
	task := newTask()
	buf := captureSlog(t)
	w := call("POST", "/api/tasks/control/batch", `{"task_ids":["`+task.ID+`"],"action":"pause"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("batch status %d body=%s", w.Code, w.Body.String())
	}
	line := logLineWith(t, buf, `msg="[task] task state changed"`, " task_id="+task.ID+" ")
	want := fmt.Sprintf(` task_id=%s action=paused cause=%s cause_code=paused_by_user source=user_batch`, task.ID, strconv.Quote(agent.AbortPausedByUser.Error())) + actor
	if !strings.HasSuffix(line, want) {
		t.Fatalf("batch log line:\n%s\nwant suffix:\n%s", line, want)
	}
	assertLogOmits(t, buf, secrets...)
}

// A caller that passes no actor still gets an actor key on the line.
func TestTaskControlNilActorIsUnknown(t *testing.T) {
	f, newTask := actorControlServer(t)
	task := newTask()
	buf := captureSlog(t)
	if result, err := f.s.applyTaskControlWithCause(task, "pause", nil, agent.AbortPausedByUser); err != nil || !result.Paused {
		t.Fatalf("pause: result=%+v err=%v", result, err)
	}
	line := logLineWith(t, buf, `msg="[task] task state changed"`, " task_id="+task.ID+" ")
	want := fmt.Sprintf(` task_id=%s action=paused cause=%s cause_code=paused_by_user actor=unknown`, task.ID, strconv.Quote(agent.AbortPausedByUser.Error()))
	if !strings.HasSuffix(line, want) {
		t.Fatalf("nil-actor log line:\n%s\nwant suffix:\n%s", line, want)
	}
}

// /pause in a chat bridge logs the chat user and the chat as separate fields.
func TestChatBridgePauseLogsBridgeUser(t *testing.T) {
	s, task, _ := bridgeCommandServer(t)
	if got := runBridgeCommand(t, s, "task", "#"+task.ID); !strings.Contains(got, "Selected task #"+task.ID) {
		t.Fatalf("/task id = %q", got)
	}
	buf := captureSlog(t)
	if got := runBridgeCommand(t, s, "pause", ""); got != "Task #"+task.ID+" paused. Its main agent still answers messages." {
		t.Fatalf("/pause = %q", got)
	}
	line := logLineWith(t, buf, `msg="[task] task state changed"`, " task_id="+task.ID+" ")
	want := fmt.Sprintf(` task_id=%s action=paused cause=%s cause_code=paused_by_user actor=chatbridge source=chatbridge bridge_user=7 chat=100`,
		task.ID, strconv.Quote(agent.AbortPausedByUser.Error()))
	if !strings.HasSuffix(line, want) {
		t.Fatalf("chat bridge pause line:\n%s\nwant suffix:\n%s", line, want)
	}
}

// spawn_task logs the task it created with actor=system source=orchestrator.
func TestSpawnTaskLogsOrchestratorActor(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	buf := captureSlog(t)
	res, err := s.toolSpawnTask().Call(ctx, json.RawMessage(`{"description":"actor audit spawn","goal":"map the lab host"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("spawn_task: err=%v res=%s", err, res.Flatten())
	}
	taskID := strings.TrimSpace(strings.TrimPrefix(res.Flatten(), "task created:"))
	t.Cleanup(func() { _, _ = m.DeleteTask(taskID, DeleteTaskOptions{}) })
	line := logLineWith(t, buf, `msg="[task] created task"`)
	want := fmt.Sprintf(` task_id=%s description="actor audit spawn" goal="map the lab host" actor=system source=orchestrator`, taskID)
	if !strings.HasSuffix(line, want) {
		t.Fatalf("spawn log line:\n%s\nwant suffix:\n%s", line, want)
	}
}
