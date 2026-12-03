package db

import (
	"context"
	"database/sql"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Tests of scripts/budget/report.sql. The file is split into statements on the "-- [id] title" comment
// lines; psql's :'name' variables are replaced by quoted literals and the statements run in order on one
// connection, BEGIN READ ONLY and ROLLBACK included. The fixture sits in the year 2100 and the window starts
// in 2099, so rows that other tests leave in the shared database fall outside every query. The test inserts
// its own rows and removes them afterwards.

const (
	budgetReportFile = "../scripts/budget/report.sql"
	budgetT0         = "2099-12-31 00:00:00+00"
	budgetTaskA      = "2100000001" // ids of tasks the fixture inserts itself (llm_usage.task_id holds the id as text)
	budgetTaskB      = "2100000002"
	budgetExpA       = 2100000001 // exploration ids of the two fixture tasks
	budgetExpB       = 2100000002
	budgetAssetA     = "d4sql-a.example.test"
	budgetProfile    = "d4sql-priced"
	budgetNoPrice    = "d4sql-unpriced"
)

var (
	budgetMarkerRe = regexp.MustCompile(`^-- \[([0-9A-Za-z.]+)\] (.*)$`)
	budgetVarRe    = regexp.MustCompile(`:'([a-z_0-9]+)'`)
	budgetLimits   = map[string]string{
		"t0":            budgetT0,
		"task_tokens":   "5000",
		"task_calls":    "3",
		"task_cost":     "0.005",
		"intent_tokens": "3000",
		"intent_calls":  "2",
	}
)

type budgetStmt struct{ id, sql string }

func budgetParse(t *testing.T, src string) []budgetStmt {
	t.Helper()
	var out []budgetStmt
	var id string
	var buf []string
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "--"):
			if len(buf) > 0 {
				t.Fatalf("a comment line inside a statement: %q", trim)
			}
			if m := budgetMarkerRe.FindStringSubmatch(trim); m != nil {
				id = m[1]
			}
		case trim == "":
		default:
			buf = append(buf, line)
			if strings.HasSuffix(trim, ";") {
				s := budgetStmt{id: id, sql: strings.Join(buf, "\n")}
				if u := strings.ToUpper(trim); u == "BEGIN READ ONLY;" || u == "ROLLBACK;" {
					s.id = ""
				}
				out = append(out, s)
				buf = nil
			}
		}
	}
	if len(buf) > 0 {
		t.Fatalf("the file ends inside a statement: %q", buf)
	}
	return out
}

func budgetSubst(t *testing.T, text string) string {
	t.Helper()
	return budgetVarRe.ReplaceAllStringFunc(text, func(m string) string {
		name := budgetVarRe.FindStringSubmatch(m)[1]
		v, ok := budgetLimits[name]
		if !ok {
			t.Fatalf("the report uses the psql variable %q, which the test does not know", name)
		}
		return "'" + v + "'"
	})
}

func budgetReadFile(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(budgetReportFile)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func budgetRun(t *testing.T, d *DB) map[string][][]string {
	t.Helper()
	ctx := context.Background()
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	out := map[string][][]string{}
	for _, s := range budgetParse(t, budgetReadFile(t)) {
		text := budgetSubst(t, s.sql)
		if s.id == "" {
			if _, err := conn.ExecContext(ctx, text); err != nil {
				_, _ = conn.ExecContext(ctx, "ROLLBACK")
				t.Fatalf("%s: %v", strings.Fields(text)[0], err)
			}
			continue
		}
		rows, err := conn.QueryContext(ctx, text)
		if err != nil {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
			t.Fatalf("section %s: %v", s.id, err)
		}
		cols, _ := rows.Columns()
		res := [][]string{}
		for rows.Next() {
			vals := make([]sql.NullString, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				rows.Close()
				_, _ = conn.ExecContext(ctx, "ROLLBACK")
				t.Fatalf("section %s: %v", s.id, err)
			}
			r := make([]string, len(cols))
			for i, v := range vals {
				r[i] = "NULL"
				if v.Valid {
					r[i] = v.String
				}
			}
			res = append(res, r)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
			t.Fatalf("section %s: %v", s.id, err)
		}
		out[s.id] = res
	}
	return out
}

func budgetWant(t *testing.T, got map[string][][]string, id string, want ...[]string) {
	t.Helper()
	g, ok := got[id]
	if !ok {
		t.Fatalf("section %s did not run", id)
	}
	if len(g) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(g, want) {
		t.Errorf("section %s\n got: %q\nwant: %q", id, g, want)
	}
}

func budgetFixture(t *testing.T) *DB {
	t.Helper()
	d := toolRagDB(t)
	clean := func() {
		if _, err := d.Exec(`DELETE FROM llm_usage WHERE task_id IN ($1,$2) OR (task_id IS NULL AND ts >= '2100-01-01')`, budgetTaskA, budgetTaskB); err != nil {
			t.Errorf("clean llm_usage: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM llm_profiles WHERE name = $1`, budgetProfile); err != nil {
			t.Errorf("clean llm_profiles: %v", err)
		}
		for _, q := range []string{
			`DELETE FROM findings WHERE task_id IN (2100000001, 2100000002)`,
			`DELETE FROM assets WHERE domain LIKE 'd4sql-%.example.test'`,
			`DELETE FROM tasks WHERE id IN (2100000001, 2100000002)`,
			`DELETE FROM explorations WHERE id IN (2100000001, 2100000002)`,
		} {
			if _, err := d.Exec(q); err != nil {
				t.Errorf("clean %q: %v", q, err)
			}
		}
	}
	clean()
	t.Cleanup(clean)
	if _, err := d.Exec(`INSERT INTO llm_profiles(name, format, model, price_input_per_m, price_output_per_m, price_cache_read_per_m, price_cache_write_per_m)
VALUES ($1,'openai','m',1,2,0.1,1.25)`, budgetProfile); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int{budgetExpA, budgetExpB} {
		if _, err := d.Exec(`INSERT INTO explorations(id, description, goal) VALUES ($1, 'd4sql', 'd4sql')`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO tasks(id, description, goal, exploration_id) VALUES ($1, 'd4sql', 'd4sql', $1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	node := func(exp int, kind, state, ts string) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, state, created_at) VALUES ($1,$2,$3,$4)`, exp, kind, state, ts); err != nil {
			t.Fatal(err)
		}
	}
	finding := func(task int, ts string) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO findings(task_id, created_at) VALUES ($1,$2)`, task, ts); err != nil {
			t.Fatal(err)
		}
	}
	asset := func(name, ts string, tasks ...int) {
		t.Helper()
		ids := make([]string, len(tasks))
		for i, v := range tasks {
			ids[i] = strconv.Itoa(v)
		}
		lit := "{" + strings.Join(ids, ",") + "}"
		if _, err := d.Exec(`INSERT INTO assets(type, domain, task_ids, created_at) VALUES ('root_domain',$1,$2::text::bigint[],$3)`, name, lit, ts); err != nil {
			t.Fatal(err)
		}
	}
	ins := func(task any, profile string, intent int64, round, in, out, cr, cw, lat int, ts, status string) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO llm_usage(ts, task_id, profile_name, intent_id, round_no, input_tokens, output_tokens, cache_read, cache_write, latency_ms, status)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, ts, task, profile, intent, round, in, out, cr, cw, lat, status); err != nil {
			t.Fatal(err)
		}
	}
	ins(budgetTaskA, budgetProfile, 1, 1, 1000, 200, 0, 0, 1000, "2100-01-01 00:00:00+00", "ok")
	ins(budgetTaskA, budgetProfile, 1, 2, 3000, 500, 2000, 0, 2000, "2100-01-01 00:00:10+00", "ok")
	ins(budgetTaskA, budgetProfile, 2, 1, 2000, 300, 0, 500, 3000, "2100-01-01 00:00:20+00", "ok")
	ins(budgetTaskA, budgetProfile, 0, 0, 100, 50, 0, 0, 500, "2100-01-01 00:00:30+00", "error")
	ins(budgetTaskB, budgetNoPrice, 5, 1, 400, 100, 0, 0, 100, "2100-01-02 00:00:00+00", "ok")
	ins(nil, budgetProfile, 0, 0, 999, 1, 0, 0, 1, "2100-01-01 12:00:00+00", "ok")           // no task: counted in coverage only
	ins(budgetTaskA, budgetProfile, 1, 1, 99999, 1, 0, 0, 1, "2099-01-01 00:00:00+00", "ok") // before the window
	// Created-after fixture. Task A stops at 00:00:20 (task level) and at 00:00:10 (intent 1). A row at exactly the
	// stop time is not after it; rows of task B and a node of another kind never count for task A.
	node(budgetExpA, "fact", "confirmed", "2100-01-01 00:00:05+00") // before both stops
	node(budgetExpA, "fact", "confirmed", "2100-01-01 00:00:15+00") // after the intent stop only
	node(budgetExpA, "fact", "confirmed", "2100-01-01 00:00:20+00") // at the task stop: not after it
	node(budgetExpA, "fact", "confirmed", "2100-01-01 00:00:25+00")
	node(budgetExpA, "fact", "origin", "2100-01-01 00:00:40+00")
	node(budgetExpA, "fact", "dismissed", "2100-01-01 00:00:45+00")
	node(budgetExpA, "intent", "open", "2100-01-01 00:00:50+00") // not a fact
	node(budgetExpB, "fact", "confirmed", "2100-01-01 00:00:50+00")
	finding(2100000001, "2100-01-01 00:00:12+00")
	finding(2100000001, "2100-01-01 00:00:35+00")
	finding(2100000002, "2100-01-01 00:00:35+00")
	asset(budgetAssetA, "2100-01-01 00:00:05+00", 2100000001)
	asset("d4sql-b.example.test", "2100-01-01 00:00:30+00", 2100000002)
	asset("d4sql-c.example.test", "2100-01-01 00:00:30+00", 2100000001)
	asset("d4sql-d.example.test", "2100-01-01 00:00:50+00", 2100000001, 2100000002)
	return d
}

// TestBudgetReportSQLReadOnly proves that the report file only reads, and that it computes the expected
// spend, cost, crossings and would-stop points on rows the test inserts itself.
func TestBudgetReportSQLReadOnly(t *testing.T) {
	src := budgetReadFile(t)
	stmts := budgetParse(t, src)
	if len(stmts) < 3 {
		t.Fatalf("only %d statements parsed", len(stmts))
	}
	if first := strings.TrimSpace(stmts[0].sql); first != "BEGIN READ ONLY;" {
		t.Errorf("first statement is %q, want BEGIN READ ONLY;", first)
	}
	if last := strings.TrimSpace(stmts[len(stmts)-1].sql); last != "ROLLBACK;" {
		t.Errorf("last statement is %q, want ROLLBACK;", last)
	}
	forbidden := regexp.MustCompile(`(?i)\b(insert|update|delete|truncate|create|alter|drop|grant|revoke|copy|vacuum|commit|set|call|do|execute|prepare|lock|listen|notify|nextval|setval|pg_sleep|temp|temporary|into)\b`)
	seen := map[string]bool{}
	for i, s := range stmts {
		if i == 0 || i == len(stmts)-1 {
			continue
		}
		head := strings.ToUpper(strings.Fields(s.sql)[0])
		if head != "SELECT" && head != "WITH" {
			t.Errorf("statement %d (%s) starts with %s: only SELECT or WITH may follow BEGIN READ ONLY", i, s.id, head)
		}
		if s.id == "" || seen[s.id] {
			t.Errorf("statement %d has a missing or repeated [id] comment (%q)", i, s.id)
		}
		seen[s.id] = true
		if m := forbidden.FindString(s.sql); m != "" {
			t.Errorf("section %s contains the word %q", s.id, m)
		}
		if strings.Count(s.sql, ";") != 1 {
			t.Errorf("section %s holds more than one statement", s.id)
		}
	}
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), `\`) {
			t.Errorf("psql meta command in the file: %q", line)
		}
	}

	d := budgetFixture(t)
	before := budgetCounts(t, d)
	got := budgetRun(t, d)
	if after := budgetCounts(t, d); after != before {
		t.Errorf("row counts changed by the report: before %v, after %v", before, after)
	}

	budgetWant(t, got, "0.1", []string{"6", "5", "2", "1", "1", "1", "1", "2100-01-01 00:00:00", "2100-01-02 00:00:00"})
	budgetWant(t, got, "1.1",
		[]string{budgetTaskA, "4", "7150", "6100", "1050", "2000", "500", "0.006525", "0", "6.5", "30.0", "true", "true", "true"},
		[]string{budgetTaskB, "1", "500", "400", "100", "0", "0", "NULL", "1", "0.1", "0.0", "false", "false", "false"})
	budgetWant(t, got, "1.2",
		[]string{budgetTaskA, "0", "1", "150", "0", "0", "0.000200", "0", "0.5", "false", "false"},
		[]string{budgetTaskA, "1", "2", "4700", "2000", "0", "0.003600", "0", "3.0", "true", "true"},
		[]string{budgetTaskA, "2", "1", "2300", "0", "500", "0.002725", "0", "3.0", "false", "false"},
		[]string{budgetTaskB, "5", "1", "500", "0", "0", "NULL", "1", "0.1", "false", "false"})
	budgetWant(t, got, "1.3",
		[]string{budgetTaskA, "0", "0", "1", "150", "0", "0", "0.000200", "0.5"},
		[]string{budgetTaskA, "1", "1", "1", "1200", "0", "0", "0.001400", "1.0"},
		[]string{budgetTaskA, "1", "2", "1", "3500", "2000", "0", "0.002200", "2.0"},
		[]string{budgetTaskA, "2", "1", "1", "2300", "0", "500", "0.002725", "3.0"},
		[]string{budgetTaskB, "5", "1", "1", "500", "0", "0", "NULL", "0.1"})
	budgetWant(t, got, "1.4",
		[]string{"intent", "4", "1400", "3980", "4700", "2", "0.003600", "3.0"},
		[]string{"task", "2", "3825", "6485", "7150", "4", "0.006525", "6.5"})
	budgetWant(t, got, "1.5",
		[]string{"intent", budgetTaskA, "1", "calls", "2", "2", "2100-01-01 00:00:10", "2", "0", "0", "5", "2", "2"},
		[]string{"intent", budgetTaskA, "1", "tokens", "3000", "2", "2100-01-01 00:00:10", "4700", "0", "0", "5", "2", "2"},
		[]string{"task", budgetTaskA, "NULL", "calls", "3", "3", "2100-01-01 00:00:20", "3", "1", "150", "3", "1", "2"},
		[]string{"task", budgetTaskA, "NULL", "cost_eur", "0.005", "3", "2100-01-01 00:00:20", "0.006325", "1", "150", "3", "1", "2"},
		[]string{"task", budgetTaskA, "NULL", "tokens", "5000", "3", "2100-01-01 00:00:20", "7000", "1", "150", "3", "1", "2"})
}

func budgetCounts(t *testing.T, d *DB) [2]int {
	t.Helper()
	var c [2]int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM llm_usage), (SELECT count(*) FROM llm_profiles)`).Scan(&c[0], &c[1]); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestBudgetReportSQLEmptyWindow checks that every section runs on a window without rows.
func TestBudgetReportSQLEmptyWindow(t *testing.T) {
	d := toolRagDB(t)
	old := budgetLimits["t0"]
	budgetLimits["t0"] = "2200-01-01 00:00:00+00"
	defer func() { budgetLimits["t0"] = old }()
	got := budgetRun(t, d)
	for _, id := range []string{"1.1", "1.2", "1.3", "1.5"} {
		budgetWant(t, got, id)
	}
}
