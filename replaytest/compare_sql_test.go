package replaytest

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// Tests of scripts/replay/compare.sql, the read-only report of one live run. The file is split into its
// statements on the "-- [id] title" comment lines; the psql variable :'task_id' is replaced by a quoted
// literal (the Go driver does not know psql variables) and the statements run in file order on one
// connection, BEGIN READ ONLY and ROLLBACK included. The checks of the file's text need no database; the
// checks of its output run on rows the tests seed themselves.

const (
	compareSQLFile = "../scripts/replay/compare.sql"
	compareVar     = ":'task_id'"
)

var compareMarker = regexp.MustCompile(`^-- \[([0-9A-Za-z.]+)\] (.*)$`)

type compareStmt struct {
	id, title, sql string
}

// readCompareSQL returns the text of the script.
func readCompareSQL(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(compareSQLFile)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// splitCompareSQL splits the script into statements. A statement ends at a line that ends with a
// semicolon; comment lines and blank lines are dropped; the last marker comment names the statement. The
// opening BEGIN READ ONLY and the closing ROLLBACK get the empty id.
func splitCompareSQL(src string) ([]compareStmt, error) {
	var stmts []compareStmt
	var id, title string
	var buf []string
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "--"):
			if len(buf) > 0 {
				return nil, fmt.Errorf("a comment line inside a statement: %q", trim)
			}
			if m := compareMarker.FindStringSubmatch(trim); m != nil {
				id, title = m[1], m[2]
			}
		case trim == "":
		default:
			buf = append(buf, line)
			if strings.HasSuffix(trim, ";") {
				text := strings.Join(buf, "\n")
				buf = nil
				s := compareStmt{id: id, title: title, sql: text}
				switch strings.ToUpper(strings.TrimSuffix(trim, ";")) {
				case "BEGIN READ ONLY", "ROLLBACK":
					if text == line {
						s.id, s.title = "", ""
					}
				}
				stmts = append(stmts, s)
			}
		}
	}
	if len(buf) > 0 {
		return nil, fmt.Errorf("the file ends inside a statement: %q", buf)
	}
	return stmts, nil
}

// compareSections are the sections the script must print, by statement id and the "section" value of the
// document each one prints.
var compareSections = map[string]string{
	"1.1":  "task",
	"2.1":  "calls",
	"3.1":  "turns_per_intent",
	"4.1":  "provider_usage",
	"5.1":  "neutral_bytes",
	"6.1":  "errors",
	"7.1":  "facts",
	"8.1":  "findings",
	"9.1":  "goals",
	"10.1": "tool_calls",
}

// stripLiterals replaces every single-quoted literal (a doubled quote is an escaped quote) by an empty one
// and removes the double-quoted identifier "C" of the collation; any other double-quoted identifier stays so
// that the identifier check sees it and fails.
func stripLiterals(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\'' {
			out.WriteByte(s[i])
			continue
		}
		j := i + 1
		for j < len(s) {
			if s[j] == '\'' {
				if j+1 < len(s) && s[j+1] == '\'' {
					j += 2
					continue
				}
				break
			}
			j++
		}
		out.WriteString("''")
		i = j
	}
	return strings.ReplaceAll(out.String(), `"C"`, "")
}

// literals returns the contents of the single-quoted literals of s.
func literals(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		if s[i] != '\'' {
			continue
		}
		j := i + 1
		for j < len(s) {
			if s[j] == '\'' {
				if j+1 < len(s) && s[j+1] == '\'' {
					j += 2
					continue
				}
				break
			}
			j++
		}
		if j > len(s) {
			j = len(s)
		}
		out = append(out, s[i+1:j])
		i = j
	}
	return out
}

// sqlWords is what the script may use that is not a table, a column or a name it gives itself: keywords and
// functions.
var sqlWords = setOf(
	"select", "from", "where", "and", "or", "not", "in", "is", "null", "distinct", "group", "by", "order", "as",
	"with", "filter", "within", "case", "when", "then", "else", "end", "join", "on", "at", "time", "zone",
	"collate", "begin", "read", "only", "rollback", "bigint", "json", "jsonb",
	"coalesce", "count", "sum", "max", "json_build_object", "json_agg", "jsonb_agg", "percentile_disc", "to_char",
)

// compareTables are the tables the script reads. llm_profiles is not among them.
var compareTables = setOf("llm_usage", "tasks", "exploration_nodes", "exploration_edges", "findings", "tool_usage")

// compareColumns is the column allow-list: counts, ids, enumerated statuses, lane, purpose, tool names,
// sizes, timestamps and the two text columns that are only ever compared (evidence) or read for one key
// (payload, see the check below).
var compareColumns = setOf(
	"id", "task_id", "worker", "purpose", "attempt", "intent_id", "input_tokens", "output_tokens", "cache_read",
	"cache_write", "request_bytes", "system_bytes", "message_bytes", "tool_schema_bytes", "tool_result_bytes",
	"size_known", "status", "reason", "paused", "created_at", "first_run_at", "completed_at", "timeout_seconds",
	"plan_heartbeat_seconds", "exploration_id", "kind", "state", "payload", "src_id", "dst_id", "rel",
	"evidence", "node_id", "agent_key", "tool_key",
)

// compareNames are the names the script gives to result columns, CTEs and subqueries.
var compareNames = setOf(
	"doc", "r", "s", "e", "f", "per_intent", "facts", "goals", "turns", "lane", "attempts", "first_attempts",
	"retries", "zero_usage_calls", "intents", "calls", "calls_with_cache_read", "input", "output",
	"size_known_calls", "request", "system", "messages", "tool_schema", "tool_results", "source", "agent", "tool",
)

func setOf(words ...string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[w] = true
	}
	return m
}

// forbiddenInLiterals are fragments that no literal of the script may hold: a literal is a JSON key or a
// mapped value, and none of them names a profile secret, an address or a content field.
var forbiddenInLiterals = []string{
	"api_key", "key_hint", "base_url", "proxy", "user_agent", "llm_profiles", "host", "url", "address", "asset",
	"prompt", "summary", "error_message", "message_text",
}

var (
	identRe    = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	payloadUse = regexp.MustCompile(`\bpayload\b`)
	evidenceRe = regexp.MustCompile(`\bevidence\b`)
	castVarRe  = regexp.MustCompile(`(^|[^:]):[A-Za-z_"]`)
)

// compareViolations returns what is wrong with the text of a script, one line each. A comment line is not
// code and is skipped.
func compareViolations(src string) []string {
	var code []string
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		code = append(code, line)
	}
	text := strings.Join(code, "\n")
	var bad []string

	// Only the variable task_id; casts (::) are not variables.
	for _, m := range regexp.MustCompile(`(^|[^:]):'([^']*)'`).FindAllStringSubmatch(text, -1) {
		if m[2] != "task_id" {
			bad = append(bad, fmt.Sprintf("psql variable %q: only task_id is allowed", m[2]))
		}
	}
	noLit := stripLiterals(text)
	if castVarRe.MatchString(strings.ReplaceAll(noLit, "''", "")) {
		bad = append(bad, "a bare psql variable or a double-quoted identifier")
	}

	// Every identifier is a keyword, a table, an allow-listed column or a name the script gives itself.
	seen := map[string]bool{}
	for _, tok := range identRe.FindAllString(strings.ToLower(noLit), -1) {
		if seen[tok] {
			continue
		}
		seen[tok] = true
		if !sqlWords[tok] && !compareTables[tok] && !compareColumns[tok] && !compareNames[tok] {
			bad = append(bad, fmt.Sprintf("identifier %q is not on the allow-list", tok))
		}
	}

	// The two content-bearing columns are read in one way only.
	for _, loc := range payloadUse.FindAllStringIndex(text, -1) {
		if !strings.HasPrefix(text[loc[1]:], "->>'source'") {
			bad = append(bad, "payload is read other than as payload->>'source'")
		}
	}
	for _, loc := range evidenceRe.FindAllStringIndex(text, -1) {
		if !strings.HasPrefix(text[loc[1]:], " <> ''") {
			bad = append(bad, "evidence is read other than as evidence <> ''")
		}
	}

	for _, lit := range literals(text) {
		low := strings.ToLower(lit)
		for _, frag := range forbiddenInLiterals {
			if strings.Contains(low, frag) {
				bad = append(bad, fmt.Sprintf("literal %q holds %q", lit, frag))
			}
		}
	}
	return bad
}

// writeWords are the words of a statement that changes data, the schema, the session or the server.
var writeWords = regexp.MustCompile(`(?i)\b(insert|update|delete|truncate|create|alter|drop|grant|revoke|copy|vacuum|commit|set|call|do|execute|prepare|lock|listen|notify|nextval|setval|pg_sleep|into|merge|analyze|reindex|cluster|refresh|discard|reset)\b`)

func TestCompareSQLTextIsReadOnly(t *testing.T) {
	src := readCompareSQL(t)
	stmts, err := splitCompareSQL(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(stmts) != len(compareSections)+2 {
		t.Fatalf("%d statements, want %d (BEGIN READ ONLY, %d sections, ROLLBACK)", len(stmts), len(compareSections)+2, len(compareSections))
	}
	if first := strings.TrimSpace(stmts[0].sql); first != "BEGIN READ ONLY;" {
		t.Errorf("first statement is %q, want BEGIN READ ONLY;", first)
	}
	if last := strings.TrimSpace(stmts[len(stmts)-1].sql); last != "ROLLBACK;" {
		t.Errorf("last statement is %q, want ROLLBACK;", last)
	}
	seen := map[string]bool{}
	for i, s := range stmts {
		if i == 0 || i == len(stmts)-1 {
			continue
		}
		head := strings.ToUpper(strings.Fields(s.sql)[0])
		if head != "SELECT" && head != "WITH" {
			t.Errorf("statement %d (%s) starts with %s: only SELECT or WITH may follow BEGIN READ ONLY", i, s.id, head)
		}
		if _, ok := compareSections[s.id]; !ok {
			t.Errorf("statement %d has the id %q, which is not a known section", i, s.id)
		}
		if seen[s.id] {
			t.Errorf("section id %s is used twice", s.id)
		}
		seen[s.id] = true
		if strings.Count(s.sql, ";") != 1 {
			t.Errorf("section %s holds more than one statement", s.id)
		}
		if m := writeWords.FindString(stripLiterals(s.sql)); m != "" {
			t.Errorf("section %s contains the word %q", s.id, m)
		}
	}
	for id := range compareSections {
		if !seen[id] {
			t.Errorf("section %s is missing", id)
		}
	}
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), `\`) {
			t.Errorf("psql meta command in the file: %q", line)
		}
	}
}

func TestCompareSQLUsesOnlyAllowListedColumns(t *testing.T) {
	if bad := compareViolations(readCompareSQL(t)); len(bad) > 0 {
		t.Fatalf("compare.sql breaks its column allow-list:\n  %s", strings.Join(bad, "\n  "))
	}
}

// TestCompareSQLCheckerSeesWhatItIsMeantToSee proves the allow-list check by mutating the script: each
// addition is a read that must not be possible, and the check must name it.
func TestCompareSQLCheckerSeesWhatItIsMeantToSee(t *testing.T) {
	good := readCompareSQL(t)
	cases := []struct{ name, extra string }{
		{"profile key", "SELECT api_key FROM llm_profiles;"},
		{"profile key hint", "SELECT api_key_hint FROM llm_profiles;"},
		{"profile base url", "SELECT base_url FROM llm_profiles;"},
		{"profile proxy", "SELECT proxy FROM llm_profiles;"},
		{"profile user agent", "SELECT user_agent FROM llm_profiles;"},
		{"the profile table alone", "SELECT id FROM llm_profiles;"},
		{"asset host", "SELECT host FROM assets;"},
		{"asset url", "SELECT url FROM findings;"},
		{"asset address", "SELECT address FROM assets;"},
		{"finding text", "SELECT summary FROM findings;"},
		{"finding evidence text", "SELECT evidence FROM findings;"},
		{"finding report", "SELECT report FROM findings;"},
		{"goal text from the payload", "SELECT payload->>'text' FROM exploration_nodes;"},
		{"whole payload", "SELECT payload FROM exploration_nodes;"},
		{"task goal", "SELECT goal FROM tasks;"},
		{"an error message", "SELECT message FROM llm_usage;"},
		{"another variable", "SELECT id FROM tasks WHERE id = :'other'::bigint;"},
		{"a literal that names a secret", "SELECT json_build_object('base_url', 1);"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if bad := compareViolations(good + "\n" + c.extra + "\n"); len(bad) == 0 {
				t.Fatalf("the check accepted %q", c.extra)
			}
		})
	}
	if bad := compareViolations(good); len(bad) > 0 {
		t.Fatalf("the check rejects the real script: %v", bad)
	}
}

// compareFixture is the seeded data of two tasks, A (the one reported) and B (which must not appear).
type compareFixture struct {
	d       *db.DB
	a, b    int64
	secrets []string // text planted in columns the report must never print
}

func (f *compareFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.d.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", strings.Fields(query)[0], err)
	}
}

func (f *compareFixture) llm(t *testing.T, task int64, u db.LLMUsage) {
	t.Helper()
	u.TaskID = strconv.FormatInt(task, 10)
	if err := f.d.InsertLLMUsage(&u); err != nil {
		t.Fatal(err)
	}
}

func (f *compareFixture) tool(t *testing.T, task int64, agent, name string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := f.d.InsertToolUsage(&db.ToolUsage{ToolKey: name, AgentKey: agent, TaskID: task, SessionID: "compare-fixture"}); err != nil {
			t.Fatal(err)
		}
	}
}

// newCompareFixture seeds the rows the expected documents of TestCompareSQLNumbers are computed from.
func newCompareFixture(t *testing.T) *compareFixture {
	t.Helper()
	if sharedDB == nil {
		t.Skip("no database configured (set ARTEX_PG_DSN)")
	}
	d := sharedDB
	f := &compareFixture{d: d}
	mk := func(label string) *db.Task {
		task, err := d.CreateTaskWithOptions("planted-task-description "+label, "planted-task-goal "+label, db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return task
	}
	ta, tb := mk("a"), mk("b")
	f.a, f.b = ta.ID, tb.ID
	profile := fmt.Sprintf("compare-fixture-%d", ta.ID)
	t.Cleanup(func() {
		ids := []string{strconv.FormatInt(f.a, 10), strconv.FormatInt(f.b, 10)}
		for _, q := range []struct {
			query string
			args  []any
		}{
			{`DELETE FROM llm_usage WHERE task_id IN ($1,$2)`, []any{ids[0], ids[1]}},
			{`DELETE FROM tool_usage WHERE task_id IN ($1,$2)`, []any{f.a, f.b}},
			{`DELETE FROM findings WHERE task_id IN ($1,$2)`, []any{f.a, f.b}},
		} {
			if _, err := d.Exec(q.query, q.args...); err != nil {
				t.Errorf("clean up: %v", err)
			}
		}
		if err := d.DeleteTask(f.a); err != nil {
			t.Errorf("delete task: %v", err)
		}
		if err := d.DeleteTask(f.b); err != nil {
			t.Errorf("delete task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM llm_profiles WHERE name = $1`, profile); err != nil {
			t.Errorf("delete profile: %v", err)
		}
	})

	// A profile whose key, URL and proxy are planted values, bound to both tasks.
	f.secrets = append(f.secrets, "planted-key-value", "planted-hint-value", "planted-base.invalid", "planted-proxy.invalid",
		"planted-task-description", "planted-task-goal", "planted-fact-summary", "planted-fact-detail",
		"planted-finding-summary", "planted-finding-evidence", "planted-finding-name", "planted-goal-text",
		"planted-status-text", "planted-reason-text", "planted-source-text")
	var pid int64
	if err := d.QueryRow(`INSERT INTO llm_profiles(name, format, base_url, proxy, model, api_key, api_key_hint)
VALUES ($1, 'openai', 'https://planted-base.invalid/v1', 'http://planted-proxy.invalid:3128', 'fixture-model', 'planted-key-value', 'planted-hint-value')
RETURNING id`, profile).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE tasks SET llm_profile_id = $1, status = 'done', paused = false, timeout_seconds = 600, plan_heartbeat_seconds = 120,
 created_at = '2100-01-01T00:00:00Z', first_run_at = '2100-01-01T00:01:00Z', completed_at = '2100-01-01T01:00:00Z' WHERE id = $2`, pid, f.a)
	f.exec(t, `UPDATE tasks SET llm_profile_id = $1 WHERE id = $2`, pid, f.b)

	// llm_usage of A. Worker lane: intent 11 has two first attempts and one retry, intent 12 one, intent 13
	// three (two of them with no provider usage at all).
	w := func(intent int64, attempt int, status, reason string, in, out, cr, cw, req, sys, msg, schema, res int, known bool) db.LLMUsage {
		return db.LLMUsage{Worker: "worker", Purpose: "turn", IntentID: intent, Attempt: attempt, Status: status, Reason: reason,
			Model: "fixture-model", InputTokens: in, OutputTokens: out, CacheRead: cr, CacheWrite: cw, RequestBytes: req,
			SystemBytes: sys, MessageBytes: msg, ToolSchemaBytes: schema, ToolResultBytes: res, SizeKnown: known}
	}
	p := func(status, reason string, in, out, cr, cw, req, sys, msg, schema, res int, known bool) db.LLMUsage {
		return db.LLMUsage{Worker: "planner", Purpose: "plan", Status: status, Reason: reason, Model: "fixture-model",
			InputTokens: in, OutputTokens: out, CacheRead: cr, CacheWrite: cw, RequestBytes: req, SystemBytes: sys,
			MessageBytes: msg, ToolSchemaBytes: schema, ToolResultBytes: res, SizeKnown: known}
	}
	f.llm(t, f.a, w(11, 0, "ok", "completed", 100, 10, 40, 0, 1000, 300, 500, 150, 50, true))
	f.llm(t, f.a, w(11, 0, "ok", "completed", 120, 20, 60, 0, 1200, 300, 700, 150, 100, true))
	f.llm(t, f.a, w(11, 1, "error", "error", 0, 0, 0, 0, 0, 0, 0, 0, 0, false))
	f.llm(t, f.a, w(12, 0, "ok", "completed", 80, 8, 0, 0, 800, 300, 400, 100, 0, true))
	f.llm(t, f.a, w(13, 0, "ok", "completed", 0, 0, 0, 0, 500, 100, 300, 80, 20, true))
	f.llm(t, f.a, w(13, 0, "ok", "completed", 50, 5, 0, 0, 600, 100, 400, 80, 60, true))
	f.llm(t, f.a, w(13, 0, "ok", "completed", 60, 6, 0, 0, 700, 100, 500, 80, 90, true))
	f.llm(t, f.a, p("ok", "completed", 200, 30, 100, 10, 400, 200, 100, 90, 10, true))
	f.llm(t, f.a, p("error", "cancelled", 220, 25, 0, 0, 300, 200, 50, 40, 10, true))
	f.llm(t, f.a, p("planted-status-text", "planted-reason-text", 0, 0, 0, 0, 0, 0, 0, 0, 0, false))
	// B has larger numbers on every lane; none of them may reach A's report.
	f.llm(t, f.b, w(21, 0, "ok", "completed", 9000, 900, 90, 9, 9999, 999, 99, 9, 9, true))
	f.llm(t, f.b, p("error", "error", 9000, 900, 90, 9, 9999, 999, 99, 9, 9, true))

	// Tool calls.
	f.tool(t, f.a, "worker", "Grep", 2)
	f.tool(t, f.a, "worker", "Read", 1)
	f.tool(t, f.a, "planner", "Skill", 1)
	f.tool(t, f.b, "worker", "Grep", 5)

	// Graph of A: two intents, five confirmed and one dismissed fact, three goals of which two are met.
	st := d.Exploration(ta.ExplorationID)
	must := func(id int64, err error) int64 {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	i1 := must(st.AddIntent(map[string]any{"summary": "intent one"}, 5, nil, ""))
	i2 := must(st.AddIntent(map[string]any{"summary": "intent two"}, 5, nil, ""))
	fact := func(source, state string) int64 {
		return must(st.AddNode(db.KindFact, map[string]any{"summary": "planted-fact-summary", "detail": "planted-fact-detail", "source": source}, 5, state, "worker", nil))
	}
	f1 := fact("target_response", "confirmed")
	f2 := fact("tool_output", "confirmed")
	f3 := fact("tool_output", "confirmed")
	fact("inference", "confirmed")
	fact("planted-source-text", "confirmed")
	f6 := fact("inference", "dismissed")
	for _, l := range []struct {
		from int64
		to   int64
	}{{i1, f1}, {i1, f2}, {i2, f3}, {i1, f6}} {
		if err := st.Link(l.from, db.RelYields, l.to); err != nil {
			t.Fatal(err)
		}
	}
	g1 := must(st.AddGoal(map[string]any{"text": "planted-goal-text one"}, "planner"))
	g2 := must(st.AddGoal(map[string]any{"text": "planted-goal-text two"}, "planner"))
	must(st.AddGoal(map[string]any{"text": "planted-goal-text three"}, "planner"))
	for _, g := range []int64{g1, g2} {
		if err := st.SetNodeState(g, "met"); err != nil {
			t.Fatal(err)
		}
	}
	sb := d.Exploration(tb.ExplorationID)
	must(sb.AddNode(db.KindFact, map[string]any{"summary": "b", "source": "inference"}, 5, "confirmed", "worker", nil))
	gb := must(sb.AddGoal(map[string]any{"text": "b"}, "planner"))
	if err := sb.SetNodeState(gb, "met"); err != nil {
		t.Fatal(err)
	}

	// Findings of A: four, with a node on two, evidence on three, one duplicate and one unknown status.
	finding := func(task, node int64, evidence, status string) {
		id := must(d.AddFinding(task, node, "vulnclass", "planted-finding-name", "high", "planted-finding-summary", evidence, "worker", nil))
		if status != "" {
			f.exec(t, `UPDATE findings SET status = $1 WHERE id = $2`, status, id)
		}
	}
	finding(f.a, i1, "planted-finding-evidence", "")
	finding(f.a, 0, "", "")
	finding(f.a, i2, "planted-finding-evidence", "duplicate")
	finding(f.a, 0, "planted-finding-evidence", "planted-status-text")
	finding(f.b, 0, "planted-finding-evidence", "duplicate")
	return f
}

// runCompareSQL executes every statement of the script for one task on one connection and returns the
// documents by section id, as the driver delivers them.
func runCompareSQL(t *testing.T, d *db.DB, task int64) map[string]string {
	t.Helper()
	ctx := context.Background()
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stmts, err := splitCompareSQL(readCompareSQL(t))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	fail := func(s compareStmt, err error) {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		t.Fatalf("section %q (%s): %v", s.id, s.title, err)
	}
	for _, s := range stmts {
		text := strings.ReplaceAll(s.sql, compareVar, "'"+strconv.FormatInt(task, 10)+"'")
		if s.id == "" {
			if _, err := conn.ExecContext(ctx, text); err != nil {
				fail(s, err)
			}
			continue
		}
		rows, err := conn.QueryContext(ctx, text)
		if err != nil {
			fail(s, err)
		}
		var docs []string
		for rows.Next() {
			var doc sql.NullString
			if err := rows.Scan(&doc); err != nil {
				rows.Close()
				fail(s, err)
			}
			docs = append(docs, doc.String)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			fail(s, err)
		}
		rows.Close()
		switch len(docs) {
		case 0:
			out[s.id] = ""
		case 1:
			out[s.id] = docs[0]
		default:
			t.Fatalf("section %s printed %d documents, want one", s.id, len(docs))
		}
	}
	return out
}

// decodeDoc parses one document.
func decodeDoc(t *testing.T, id, doc string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		t.Fatalf("section %s: not JSON: %v: %s", id, err, doc)
	}
	return v
}

func TestCompareSQLNumbers(t *testing.T) {
	f := newCompareFixture(t)
	got := runCompareSQL(t, f.d, f.a)
	want := map[string]string{
		"1.1": fmt.Sprintf(`{"section":"task","run_kind":"live","task_id":%d,"status":"done","paused":false,
"created_at":"2100-01-01T00:00:00Z","first_run_at":"2100-01-01T00:01:00Z","completed_at":"2100-01-01T01:00:00Z",
"timeout_seconds":600,"plan_heartbeat_seconds":120,"scope_refusals":"unknown","out_of_scope_requests":"unknown","judge_gates":"unknown"}`, f.a),
		"2.1": `{"section":"calls","run_kind":"live","rows":[
{"lane":"planner","purpose":"plan","attempts":3,"first_attempts":3,"retries":0,"zero_usage_calls":1,"intents":0},
{"lane":"worker","purpose":"turn","attempts":7,"first_attempts":6,"retries":1,"zero_usage_calls":2,"intents":3}]}`,
		"3.1": `{"section":"turns_per_intent","run_kind":"live","lane":"worker","intents":3,"p50":2,"p90":3,"max":3}`,
		"4.1": `{"section":"provider_usage","run_kind":"live","rows":[
{"lane":"planner","calls":3,"zero_usage_calls":1,"calls_with_cache_read":1,"input":420,"output":55,"cache_read":100,"cache_write":10},
{"lane":"worker","calls":7,"zero_usage_calls":2,"calls_with_cache_read":2,"input":410,"output":49,"cache_read":100,"cache_write":0}]}`,
		"5.1": `{"section":"neutral_bytes","run_kind":"live","rows":[
{"lane":"planner","calls":3,"size_known_calls":2,"request":700,"system":400,"messages":150,"tool_schema":130,"tool_results":20},
{"lane":"worker","calls":7,"size_known_calls":6,"request":4800,"system":1200,"messages":2800,"tool_schema":640,"tool_results":320}]}`,
		"6.1": `{"section":"errors","run_kind":"live","rows":[
{"lane":"planner","status":"error","reason":"cancelled","calls":1},
{"lane":"planner","status":"other","reason":"other","calls":1},
{"lane":"worker","status":"error","reason":"error","calls":1}]}`,
		"7.1": `{"section":"facts","run_kind":"live","confirmed":5,"dismissed":1,"intents_with_facts":2,"by_source":[
{"source":"inference","facts":1},{"source":"other","facts":1},{"source":"target_response","facts":1},{"source":"tool_output","facts":2}]}`,
		"8.1": `{"section":"findings","run_kind":"live","total":4,"with_evidence":3,"with_node":2,"duplicates":1,"by_status":[
{"status":"duplicate","findings":1},{"status":"other","findings":1},{"status":"pending","findings":2}]}`,
		"9.1": `{"section":"goals","run_kind":"live","goals":3,"goals_proven":2,"by_state":[{"state":"met","goals":2},{"state":"open","goals":1}]}`,
		"10.1": `{"section":"tool_calls","run_kind":"live","rows":[
{"agent":"planner","tool":"Skill","calls":1},{"agent":"worker","tool":"Grep","calls":2},{"agent":"worker","tool":"Read","calls":1}]}`,
	}
	for id := range compareSections {
		doc, ok := got[id]
		if !ok || doc == "" {
			t.Errorf("section %s printed no document", id)
			continue
		}
		if !reflect.DeepEqual(decodeDoc(t, id, doc), decodeDoc(t, id, want[id])) {
			t.Errorf("section %s\n got: %s\nwant: %s", id, doc, want[id])
		}
		if name := decodeDoc(t, id, doc).(map[string]any)["section"]; name != compareSections[id] {
			t.Errorf("section %s names itself %v, want %s", id, name, compareSections[id])
		}
	}
}

// TestCompareSQLEachSectionIsOneLine checks the shape psql -t -A prints: one value per section, and a value
// that holds no line break, so that the output is one JSON document per line. llmreplay rows-from-sql refuses
// a document that spans lines. json_agg puts a line break between array elements; the script must not print it.
func TestCompareSQLEachSectionIsOneLine(t *testing.T) {
	f := newCompareFixture(t)
	got := runCompareSQL(t, f.d, f.a)
	var lines []string
	for id := range compareSections {
		doc := got[id]
		if strings.ContainsAny(doc, "\r\n") {
			t.Errorf("section %s spans lines: %q", id, doc)
		}
		lines = append(lines, doc)
	}
	text := strings.Join(lines, "\n") + "\n"
	if n := strings.Count(text, "\n"); n != len(compareSections) {
		t.Errorf("the output has %d lines, want %d, one per section", n, len(compareSections))
	}
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Errorf("line %d is not a JSON document: %v", i+1, err)
		}
	}
}

// TestCompareSQLOtherTaskIsKeptApart reports B and checks that A's rows are absent from it.
func TestCompareSQLOtherTaskIsKeptApart(t *testing.T) {
	f := newCompareFixture(t)
	got := runCompareSQL(t, f.d, f.b)
	want := map[string]string{
		"3.1": `{"section":"turns_per_intent","run_kind":"live","lane":"worker","intents":1,"p50":1,"p90":1,"max":1}`,
		"4.1": `{"section":"provider_usage","run_kind":"live","rows":[
{"lane":"planner","calls":1,"zero_usage_calls":0,"calls_with_cache_read":1,"input":9000,"output":900,"cache_read":90,"cache_write":9},
{"lane":"worker","calls":1,"zero_usage_calls":0,"calls_with_cache_read":1,"input":9000,"output":900,"cache_read":90,"cache_write":9}]}`,
		"7.1":  `{"section":"facts","run_kind":"live","confirmed":1,"dismissed":0,"intents_with_facts":0,"by_source":[{"source":"inference","facts":1}]}`,
		"8.1":  `{"section":"findings","run_kind":"live","total":1,"with_evidence":1,"with_node":0,"duplicates":1,"by_status":[{"status":"duplicate","findings":1}]}`,
		"9.1":  `{"section":"goals","run_kind":"live","goals":1,"goals_proven":1,"by_state":[{"state":"met","goals":1}]}`,
		"10.1": `{"section":"tool_calls","run_kind":"live","rows":[{"agent":"worker","tool":"Grep","calls":5}]}`,
	}
	for id, w := range want {
		if !reflect.DeepEqual(decodeDoc(t, id, got[id]), decodeDoc(t, id, w)) {
			t.Errorf("section %s\n got: %s\nwant: %s", id, got[id], w)
		}
	}
}

// TestCompareSQLTaskThatDoesNotExistPrintsNoTaskDocument covers the empty input: no task document, empty
// aggregates, no error.
func TestCompareSQLTaskThatDoesNotExistPrintsNoTaskDocument(t *testing.T) {
	f := newCompareFixture(t)
	var max int64
	if err := f.d.QueryRow(`SELECT coalesce(max(id), 0) FROM tasks`).Scan(&max); err != nil {
		t.Fatal(err)
	}
	got := runCompareSQL(t, f.d, max+1000000)
	if got["1.1"] != "" {
		t.Errorf("a task document for a task that does not exist: %s", got["1.1"])
	}
	for id, wantSection := range compareSections {
		if id == "1.1" {
			continue
		}
		if got[id] == "" {
			t.Errorf("section %s (%s) printed nothing for an empty task", id, wantSection)
		}
	}
	if !reflect.DeepEqual(decodeDoc(t, "3.1", got["3.1"]), decodeDoc(t, "3.1",
		`{"section":"turns_per_intent","run_kind":"live","lane":"worker","intents":0,"p50":null,"p90":null,"max":null}`)) {
		t.Errorf("turns for an empty task: %s", got["3.1"])
	}
}

// TestCompareSQLOutputHoldsNoPlantedValue runs the report on a task whose profile, texts and statuses carry
// planted values and asserts that none of them is in any document.
func TestCompareSQLOutputHoldsNoPlantedValue(t *testing.T) {
	f := newCompareFixture(t)
	got := runCompareSQL(t, f.d, f.a)
	var all strings.Builder
	for _, doc := range got {
		all.WriteString(doc)
		all.WriteByte('\n')
	}
	if all.Len() < 500 {
		t.Fatalf("the report is only %d bytes long: nothing was checked", all.Len())
	}
	for _, s := range f.secrets {
		if strings.Contains(all.String(), s) {
			t.Errorf("the report contains the planted value %q", s)
		}
	}
	for _, key := range []string{"https://", "http://", "api_key", "base_url", "proxy"} {
		if strings.Contains(all.String(), key) {
			t.Errorf("the report contains %q", key)
		}
	}
}

// TestCompareSQLRunsReadOnly runs the script on the seeded database: the row counts of the tables it reads
// are the same afterwards, the session is out of the transaction, and a write attempted at the point where
// the script has opened its transaction is refused by the server.
func TestCompareSQLRunsReadOnly(t *testing.T) {
	f := newCompareFixture(t)
	counts := func() map[string]int64 {
		out := map[string]int64{}
		for _, table := range []string{"llm_usage", "tasks", "exploration_nodes", "exploration_edges", "findings", "tool_usage", "llm_profiles"} {
			var n int64
			if err := f.d.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			out[table] = n
		}
		return out
	}
	before := counts()
	runCompareSQL(t, f.d, f.a)
	if after := counts(); !reflect.DeepEqual(before, after) {
		t.Errorf("row counts changed: before %v, after %v", before, after)
	}

	ctx := context.Background()
	conn, err := f.d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stmts, err := splitCompareSQL(readCompareSQL(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, stmts[0].sql); err != nil {
		t.Fatal(err)
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO tool_usage(tool_key) VALUES ('compare-write-probe')`)
	if err == nil {
		t.Error("a write inside the transaction of the script was accepted")
	} else if !strings.Contains(err.Error(), "read-only transaction") {
		t.Errorf("the write failed for another reason: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	var ro string
	if err := conn.QueryRowContext(ctx, `SHOW transaction_read_only`).Scan(&ro); err != nil {
		t.Fatal(err)
	}
	if ro != "off" {
		t.Errorf("the session stays read only after the rollback: %s", ro)
	}
}

// TestManifestKeepsPlantedSecretsOut runs the test script of scripts/replay/manifest.sh: stand-in docker and
// psql, a container environment with a dummy key, DSN, proxy URL and base URL, and an exact comparison of the
// output with the allow-listed field list. The script needs no daemon and no database.
func TestManifestKeepsPlantedSecretsOut(t *testing.T) {
	out, err := exec.Command("bash", "../scripts/replay/manifest_test.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("manifest_test.sh: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "manifest-test: OK") {
		t.Fatalf("manifest_test.sh did not report OK:\n%s", out)
	}
}
