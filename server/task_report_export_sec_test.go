package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"iter"
	"net/url"
	"strings"
	"testing"

	"github.com/mkilijanek/Norma/llm"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// The canaries are synthetic secrets with the characters that change under escaping: a double
// quote, a backslash, angle brackets, an ampersand and non-ASCII letters.
const (
	canaryCurrent  = `Cur"rent\pw<&é1` // declared through the HTTP API, still current
	canaryRotated  = `Rot"ated\pw<&é2` // saved by the agent, then overwritten by canarySecond
	canarySecond   = `Seco"nd\pw<&é3`  // the current password of the rotated credential
	canaryDeleted  = `Del"eted\pw<&é4` // saved by the agent, then deleted through the HTTP API
	canaryProfile  = `sk-prof"ile\key<&é5`
	canaryEnvKey   = `sk-env"ironment\key<&é6`
	canaryProxyPw  = `Prox"y\pw<&é7`
	canaryComment  = `Comm"ent\body<&é8`
	canaryAuth     = `Aut"h\token<&é9`   // asset authentication, only in the retest snapshot
	canaryDeclared = `Decl"ared\pw<&é10` // declared through the HTTP API, listed by an agent, then deleted
	canaryOverview = `Over"view\pw<&é11` // declared after the agent run, seen only by graph_overview, used in a command, then deleted
)

func jsonBody(s string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	_ = enc.Encode(s)
	out := strings.TrimSuffix(buf.String(), "\n")
	return out[1 : len(out)-1]
}

// canaryForms lists what a leak of the secret can look like: raw, as it sits inside a CSV quoted
// cell, JSON-escaped with and without HTML escaping, URL-escaped, and, for an account, as the
// basic-authentication base64 of user:secret with and without padding.
func canaryForms(secret, user string) []string {
	forms := []string{secret, strings.ReplaceAll(secret, `"`, `""`), jsonBody(secret, true), jsonBody(secret, false),
		url.QueryEscape(secret), url.PathEscape(secret)}
	if user != "" {
		raw := []byte(user + ":" + secret)
		forms = append(forms, base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw))
	}
	return forms
}

// assertAbsent fails when any form appears in a member's bytes or in a parsed cell.
func assertAbsent(t *testing.T, b bundle, what string, forms []string) {
	t.Helper()
	for _, form := range forms {
		for name, data := range b.files {
			if bytes.Contains(data, []byte(form)) {
				t.Errorf("%s: form %q is in %s", what, form, name)
			}
			if strings.HasSuffix(name, ".csv") {
				for _, row := range b.table(t, name).rows {
					for col, v := range row {
						if strings.Contains(v, form) {
							t.Errorf("%s: form %q is in a parsed cell of %s (%s)", what, form, name, col)
						}
					}
				}
			}
		}
	}
}

// scriptedProvider is a model that makes one tool call per turn and then answers.
type scriptedProvider struct {
	turns [][]llm.StreamEvent
	n     int
}

func newScript(calls ...[2]string) *scriptedProvider {
	p := &scriptedProvider{}
	for i, c := range calls {
		p.turns = append(p.turns, []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("c%d", i), ToolName: c[0]},
			{Type: llm.SEToolInputJSON, Text: c[1]},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		})
	}
	p.turns = append(p.turns, []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}})
	return p
}

func (p *scriptedProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	evs := p.turns[min(p.n, len(p.turns)-1)]
	p.n++
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range evs {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *scriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func call(tool string, input any) [2]string {
	raw, err := json.Marshal(input)
	if err != nil {
		panic(err)
	}
	return [2]string{tool, string(raw)}
}

// runWorker runs the real worker on an intent with a scripted model. The tools are the worker's
// own, and every record the worker's recorder emits is stored through the engine's activity path.
func (e *exportEnv) runWorker(task *Task, intent int64, script *scriptedProvider, extra ...actool.CoreTool) {
	e.t.Helper()
	es := e.pg.Exploration(task.ExpID)
	node, err := es.GetNode(intent)
	if err != nil {
		e.t.Fatal(err)
	}
	taskID := int64(0)
	fmt.Sscan(task.ID, &taskID)
	w := agent.NewWorker(script, "fixture", e.t.TempDir(), nil, 100000, 40, extra...)
	if _, _, err := w.Execute(context.Background(), "work#1", taskID, e.pg.Assets(), es, node, nil,
		func(a db.Activity) { e.s.engine.emitActivity(task, a) }, nil, nil); err != nil {
		e.t.Fatalf("worker: %v", err)
	}
	if script.n != len(script.turns) {
		e.t.Fatalf("the worker consumed %d of %d scripted turns", script.n, len(script.turns))
	}
}

type secretFx struct {
	task                            *Task
	taskID                          int64
	intent, node, finding, asset    int64
	alice, carol, dave, erin, frank int64
	boundaryFragment                string
}

// buildSecretFixture plants the canaries through the real paths: the HTTP API for declared
// credentials, the worker's own tools and recorder for what an agent saves, lists, inserts and
// runs, the retest tool for the retest context, the comment API for a comment, the profile table
// for a key.
func (e *exportEnv) buildSecretFixture() *secretFx {
	e.t.Helper()
	x := &secretFx{}
	var err error
	if x.task, err = e.m.CreateTaskWithOptions("Synthetic description", "Synthetic goal", db.TaskCreateOptions{Name: "Synthetic secrets"}); err != nil {
		e.t.Fatal(err)
	}
	fmt.Sscan(x.task.ID, &x.taskID)
	es := e.pg.Exploration(x.task.ExpID)
	x.intent = e.addNode(es, "intent", "done", "Synthetic intent")
	x.node = e.addNode(es, "finding", "confirmed", "Synthetic finding node")
	e.link(es, x.intent, "yields", x.node)
	x.asset = e.id(`INSERT INTO assets(type, ip, auth) VALUES ('ip','192.0.2.60', ARRAY[$1::jsonb]) RETURNING id`,
		`{"type":"basic","username":"svc","password":`+jsonString(canaryAuth)+`}`)
	x.finding = e.addFinding(x.taskID, x.node, "high", "Synthetic finding")
	e.exec(`UPDATE findings SET asset_ids=$2::jsonb WHERE id=$1`, x.finding, fmt.Sprintf("[%d]", x.asset))
	e.exec(`INSERT INTO llm_profiles(name,format,model,api_key) VALUES ('synthetic','openai','m',$1)`, canaryProfile)
	x.alice = e.credential(x.taskID, "api.example.com", "alice", canaryCurrent)
	x.erin = e.credential(x.taskID, "api.example.com", "erin", canaryDeclared)

	// where the stored summary of a long command is cut by the recorder (200 characters of the
	// input), the first characters of the secret are left in it
	pad := strings.Repeat("x", 175)
	boundary := "echo " + pad + canaryCurrent
	x.boundaryFragment = jsonBody(canaryCurrent, true)[:8]

	e.runWorker(x.task, x.intent, newScript(
		call("save_task_credential", map[string]string{"domain": "old.example.com", "username": "carol", "password": canaryRotated}),
		call("save_task_credential", map[string]string{"domain": "old.example.com", "username": "carol", "password": canarySecond}),
		call("save_task_credential", map[string]string{"domain": "gone.example.com", "username": "dave", "password": canaryDeleted}),
		// the tool declares a required property with an empty name, so a call needs one
		call("list_task_credentials", map[string]any{"": ""}),
		call("insert_assets", map[string]any{"assets": []any{map[string]any{"type": "ip", "ip": "192.0.2.61",
			"auth": []any{map[string]string{"type": "basic", "username": "alice", "password": canaryCurrent}}}}}),
		call("Bash", map[string]string{"command": "echo curl -u alice:" + canaryCurrent + " https://example.com/ ; echo Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte("alice:"+canaryCurrent)) + " ; echo erin:" + canaryDeclared + " ; echo " +
			base64.StdEncoding.EncodeToString([]byte("erin:"+canaryDeclared))}),
		call("Bash", map[string]string{"command": boundary}),
	))

	// A credential the operator declares after the run is seen by the planner's graph overview only,
	// which lists every credential with its password; the planner's rows have no node, so they are
	// read for the scrub list and never exported. An agent then uses the password in a command.
	x.frank = e.credential(x.taskID, "api.example.com", "frank", canaryOverview)
	tools := agent.NewToolSet(es, "planner")
	tools.SetTaskID(x.taskID)
	overview := workflowCall(e.t, context.Background(), tools.GraphOverviewTool(), map[string]any{}, false)
	if !strings.Contains(overview, "task_credentials") {
		e.t.Fatalf("the graph overview has no credentials (the fixture is wrong): %s", overview)
	}
	e.act(x.task, 0, "planner", "tool_use", "graph_overview", "go1", "{}", false)
	e.act(x.task, 0, "planner", "tool_result", "graph_overview", "go1", overview, false)
	e.act(x.task, x.intent, "work#1", "tool_use", "Bash", "fr1", mustJSONObject(map[string]string{"command": "curl -u frank:" + canaryOverview + " https://example.com/ -H 'Authorization: Basic " +
		base64.StdEncoding.EncodeToString([]byte("frank:"+canaryOverview)) + "'"}), false)

	// what the agent saved is now in the activity rows; the operator removes one credential
	x.carol = e.id(`SELECT id FROM task_credentials WHERE task_id=$1 AND username='carol'`, x.taskID)
	x.dave = e.id(`SELECT id FROM task_credentials WHERE task_id=$1 AND username='dave'`, x.taskID)
	for _, id := range []int64{x.dave, x.erin, x.frank} {
		if w := e.do("DELETE", fmt.Sprintf("/api/tasks/%d/credentials/%d", x.taskID, id), ""); w.Code != 200 {
			e.t.Fatalf("delete credential %d: %d %s", id, w.Code, w.Body.String())
		}
	}

	// the retest agent's context tool, run by its own handler; its result is stored as a worker row
	r, _, _, err := e.pg.CreateFindingRetest(context.Background(), x.finding, "")
	if err != nil {
		e.t.Fatal(err)
	}
	ctxTool := workflowTool(e.t, e.s.findingRetestTools(), "get_finding_retest_context")
	out := workflowCall(e.t, intercept.WithConvID(context.Background(), *r.ConversationID), ctxTool, map[string]any{}, false)
	if !strings.Contains(out, "auth") {
		e.t.Fatalf("the retest context does not carry the asset authentication (the fixture is wrong): %s", out)
	}
	e.act(x.task, x.intent, "work#1", "tool_use", "get_finding_retest_context", "rc1", "{}", false)
	e.act(x.task, x.intent, "work#1", "tool_result", "get_finding_retest_context", "rc1", out, false)

	if _, err := e.pg.AddFindingComment(context.Background(), x.finding, "operator", "ARTEX", "comment "+canaryComment); err != nil {
		e.t.Fatal(err)
	}
	e.pinTimes()
	return x
}

func mustJSONObject(v map[string]string) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func jsonString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestReportExportContainsNoKnownSecretInAnyForm(t *testing.T) {
	cfg := agent.Config{APIKey: canaryEnvKey, Proxy: (&url.URL{Scheme: "http", User: url.UserPassword("proxyuser", canaryProxyPw), Host: "proxy.example.com:3128"}).String()}
	e := newExportEnv(t, "rx_sec", WithEnvLLM(cfg, true))
	x := e.buildSecretFixture()

	// free text of the task and of a finding goes through the scrubber like a tool payload
	e.exec(`UPDATE findings SET evidence='proof '||$2, summary=$2 WHERE id=$1`, x.finding, canaryCurrent)
	e.exec(`UPDATE tasks SET description='declared '||$2, goal=$2 WHERE id=$1`, x.taskID, canaryRotated)

	// the fixture really holds the secrets where the export reads them
	var stored int
	if err := e.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND (detail LIKE '%'||$2||'%' OR detail LIKE '%'||$3||'%')`,
		x.task.ExpID, "Rot", "Del").Scan(&stored); err != nil || stored < 2 {
		t.Fatalf("the activity log does not hold the historical secrets (%d rows, %v)", stored, err)
	}
	var summary string
	if err := e.pg.QueryRow(`SELECT summary FROM activity WHERE exploration_id=$1 AND tool='Bash' AND detail LIKE '%xxxxxxxxxx%'`, x.task.ExpID).Scan(&summary); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, x.boundaryFragment) {
		t.Fatalf("the stored summary was not cut inside the secret (precondition): %q", summary)
	}

	for _, query := range []string{"activity=linked", "activity=full", "activity=none"} {
		b := e.mustExport(x.taskID, query)
		assertAbsent(t, b, "current credential "+query, canaryForms(canaryCurrent, "alice"))
		assertAbsent(t, b, "rotated credential "+query, canaryForms(canaryRotated, "carol"))
		assertAbsent(t, b, "second password "+query, canaryForms(canarySecond, "carol"))
		assertAbsent(t, b, "deleted credential "+query, canaryForms(canaryDeleted, "dave"))
		assertAbsent(t, b, "declared then deleted "+query, canaryForms(canaryDeclared, "erin"))
		assertAbsent(t, b, "seen by the graph overview only "+query, canaryForms(canaryOverview, "frank"))
		assertAbsent(t, b, "profile key "+query, canaryForms(canaryProfile, ""))
		assertAbsent(t, b, "environment key "+query, canaryForms(canaryEnvKey, ""))
		assertAbsent(t, b, "proxy password "+query, canaryForms(canaryProxyPw, "proxyuser"))
		assertAbsent(t, b, "comment body "+query, canaryForms(canaryComment, ""))
		assertAbsent(t, b, "retest snapshot "+query, canaryForms(canaryAuth, ""))
		assertAbsent(t, b, "cut summary "+query, []string{x.boundaryFragment})
	}

	b := e.mustExport(x.taskID, "activity=linked")
	all := string(b.files["activity.csv"]) + string(b.files["finding_steps.csv"]) + string(b.files["reproduction.csv"])
	for _, marker := range []string{
		fmt.Sprintf("[REDACTED:task_credential#%d]", x.alice), fmt.Sprintf("[REDACTED:task_credential#%d]", x.carol),
		"[REDACTED:task_credential#old]", "[OMITTED:retest_context]", "[OMITTED:credential_list]",
	} {
		if !strings.Contains(all, marker) {
			t.Errorf("no %s in the activity files", marker)
		}
	}
	// the markers of the environment secrets: plant them where a tool result would carry them
	e.act(x.task, x.intent, "work#1", "tool_result", "bash", "env1", "key "+canaryEnvKey+" via "+(&url.URL{Scheme: "http", User: url.UserPassword("proxyuser", canaryProxyPw), Host: "proxy.example.com:3128"}).String()+" and "+canaryProfile, false)
	b2 := e.mustExport(x.taskID, "activity=linked")
	act := string(b2.files["activity.csv"])
	for _, marker := range []string{"[REDACTED:llm_api_key]", "[REDACTED:llm_proxy_credential]"} {
		if !strings.Contains(act, marker) {
			t.Errorf("no %s in activity.csv", marker)
		}
	}
	assertAbsent(t, b2, "environment key after the late row", canaryForms(canaryEnvKey, ""))
	assertAbsent(t, b2, "proxy password after the late row", canaryForms(canaryProxyPw, "proxyuser"))
	assertAbsent(t, b2, "profile key after the late row", canaryForms(canaryProfile, ""))

	if f := b.table(t, "findings.csv").rows[0]; f["evidence"] != fmt.Sprintf("proof [REDACTED:task_credential#%d]", x.alice) || f["summary"] != fmt.Sprintf("[REDACTED:task_credential#%d]", x.alice) {
		t.Errorf("finding text is not scrubbed: evidence %q summary %q", f["evidence"], f["summary"])
	}
	if tk := b.table(t, "task.csv").rows[0]; tk["description"] != fmt.Sprintf("declared [REDACTED:task_credential#%d]", x.carol) || tk["goal"] != fmt.Sprintf("[REDACTED:task_credential#%d]", x.carol) {
		t.Errorf("task text is not scrubbed: description %q goal %q", tk["description"], tk["goal"])
	}

	// the summary of the long command is rebuilt from the scrubbed payload
	var row map[string]string
	for _, r := range b.table(t, "activity.csv").rows {
		if r["tool"] == "Bash" && strings.Contains(r["detail"], "xxxxxxxxxx") {
			row = r
		}
	}
	if row == nil || !strings.HasPrefix(row["summary"], "Bash {\"command\":\"echo xxx") || !strings.Contains(row["summary"], "[REDACTE") {
		t.Fatalf("the summary of the long command was not rebuilt from the scrubbed payload: %v", row)
	}

	m := b.manifest(t)
	if m.OmittedPayloads["[OMITTED:retest_context]"] != 1 || m.OmittedPayloads["[OMITTED:credential_list]"] != 1 {
		t.Errorf("omitted_payloads: %v", m.OmittedPayloads)
	}
	if m.ShortSecretsNotScrubbed != 0 {
		t.Errorf("short_secrets_not_scrubbed: %d", m.ShortSecretsNotScrubbed)
	}
	cred := b.table(t, "credentials.csv")
	if len(cred.rows) != 2 || cred.find("id", fmt.Sprint(x.alice))["password_present"] != "true" || cred.find("id", fmt.Sprint(x.alice))["scrubbed"] != "true" {
		t.Errorf("credentials.csv: %v", cred.rows)
	}
	for _, row := range cred.rows {
		for col := range row {
			if strings.Contains(col, "password") && col != "password_present" && col != "password_len" {
				t.Errorf("credentials.csv has a column %s", col)
			}
		}
	}
}

// The environment key and proxy password are scrubbed whether or not the environment config was
// accepted as a usable provider.
func TestReportExportScrubsEnvironmentSecretsWhetherOrNotConfigured(t *testing.T) {
	for _, ok := range []bool{true, false} {
		t.Run(fmt.Sprintf("configured=%v", ok), func(t *testing.T) {
			cfg := agent.Config{APIKey: canaryEnvKey, Proxy: (&url.URL{Scheme: "http", User: url.UserPassword("proxyuser", canaryProxyPw), Host: "proxy.example.com"}).String()}
			e := newExportEnv(t, "rx_env", WithEnvLLM(cfg, ok))
			task, err := e.m.CreateTaskWithOptions("Synthetic description", "Synthetic goal", db.TaskCreateOptions{Name: "Synthetic env"})
			if err != nil {
				t.Fatal(err)
			}
			var id int64
			fmt.Sscan(task.ID, &id)
			es := e.pg.Exploration(task.ExpID)
			intent := e.addNode(es, "intent", "done", "Synthetic intent")
			n := e.addNode(es, "finding", "confirmed", "Synthetic finding node")
			e.link(es, intent, "yields", n)
			e.addFinding(id, n, "low", "Synthetic finding")
			e.act(task, intent, "work#1", "tool_result", "bash", "e1", "key "+canaryEnvKey+" proxy "+canaryProxyPw, false)
			b := e.mustExport(id, "")
			assertAbsent(t, b, "environment key", canaryForms(canaryEnvKey, ""))
			assertAbsent(t, b, "proxy password", canaryForms(canaryProxyPw, "proxyuser"))
			act := string(b.files["activity.csv"])
			if !strings.Contains(act, "[REDACTED:llm_api_key]") || !strings.Contains(act, "[REDACTED:llm_proxy_credential]") {
				t.Errorf("markers missing: %s", act)
			}
		})
	}
}

// An agent input that does not parse yields no password to scrub; it is replaced and counted.
func TestReportExportReplacesAnUnparseableCredentialInput(t *testing.T) {
	e := newExportEnv(t, "rx_omit")
	task, err := e.m.CreateTaskWithOptions("Synthetic description", "Synthetic goal", db.TaskCreateOptions{Name: "Synthetic omit"})
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	fmt.Sscan(task.ID, &id)
	es := e.pg.Exploration(task.ExpID)
	intent := e.addNode(es, "intent", "done", "Synthetic intent")
	n := e.addNode(es, "finding", "confirmed", "Synthetic finding node")
	e.link(es, intent, "yields", n)
	e.addFinding(id, n, "low", "Synthetic finding")
	e.act(task, intent, "work#1", "tool_use", "save_task_credential", "s1", `{"domain": "api.example.com", "password": "never parsed`, false)
	b := e.mustExport(id, "")
	if w := b.table(t, "activity.csv").find("tool", "save_task_credential"); w == nil || w["detail"] != "[OMITTED:credential_input]" {
		t.Fatalf("unparseable credential input: %v", w)
	}
	if m := b.manifest(t); m.OmittedPayloads["[OMITTED:credential_input]"] != 1 {
		t.Fatalf("omitted_payloads: %v", m.OmittedPayloads)
	}
	if bytes.Contains(b.files["finding_steps.csv"], []byte("never parsed")) || bytes.Contains(b.files["reproduction.csv"], []byte("never parsed")) {
		t.Fatal("the step files carry the unparseable input")
	}
}
