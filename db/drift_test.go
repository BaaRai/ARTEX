package db

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db/catalog"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Schema drift report (issue #85). The report is logged after the migrations, under the schema lock; it is
// report only, content-free, capped, and for PostgreSQL 16.

var (
	driftNoneLine = regexp.MustCompile(`(?m)^\[schema\] drift: none \(\d+ objects checked in \S+\)$`)
	driftAnyLine  = regexp.MustCompile(`(?m)^\[schema\] drift: .*$`)
)

// driftLines returns the "[schema] drift: ..." lines of a log.
func driftLines(logText string) []string { return driftAnyLine.FindAllString(logText, -1) }

// AC2: a fresh start and a start on every recorded shape report no drift.
func TestDriftReportIsNoneOnFreshAndOnEveryRecordedShape(t *testing.T) {
	srv := dbtest.RequireServer(t)
	check := func(t *testing.T, dsn string, logs func() string) {
		t.Helper()
		startup(t, dsn)
		lines := driftLines(logs())
		if len(lines) != 1 || !driftNoneLine.MatchString(lines[0]) {
			t.Fatalf("drift lines = %q, want exactly one \"drift: none (N objects checked in T)\"", lines)
		}
	}
	t.Run("fresh", func(t *testing.T) {
		logs := dbtest.CaptureLog(t)
		tmp := dbtest.TempDatabase(t, srv, "driftfresh")
		check(t, tmp.DSN, logs)
	})
	for _, sh := range matrixShapes {
		sh := sh
		t.Run(sh.name, func(t *testing.T) {
			logs := dbtest.CaptureLog(t)
			tmp := buildShape(t, srv, sh)
			check(t, tmp.DSN, logs)
		})
	}
}

// AC3 and AC5: a changed index, an extra index, a dropped trigger and an INVALID index. The start continues,
// a line names each object and the kind of difference, and no row changes (the same check as a repeated start).
// schema.sql re-creates its triggers and checks on every start, so the trigger and the indexes below are
// objects that only a migration (5003, 0004) or an index of schema.sql made: nothing repairs them.
func TestDriftReportNamesEachDifferenceAndTheStartContinues(t *testing.T) {
	srv := dbtest.RequireServer(t)
	cases := []struct {
		name, mutation string
		want           []string
	}{
		{"changed index", `DROP INDEX idx_llm_usage_ts; CREATE INDEX idx_llm_usage_ts ON llm_usage(ts DESC)`,
			[]string{"drift: changed index idx_llm_usage_ts"}},
		{"extra index", `CREATE INDEX idx_drift_extra ON tasks(id)`,
			[]string{"drift: extra index idx_drift_extra"}},
		{"dropped trigger", `DROP TRIGGER trg_conversation_detection_delete ON conversations`,
			[]string{"drift: missing trigger conversations.trg_conversation_detection_delete"}},
		{"invalid index", `UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'idx_act_latest'::regclass`,
			[]string{"drift: changed index idx_act_latest (not valid)"}},
		{"disabled trigger", `ALTER TABLE conversations DISABLE TRIGGER trg_conversation_detection_delete`,
			[]string{"drift: changed trigger conversations.trg_conversation_detection_delete (disabled)"}},
		{"unvalidated constraint", `ALTER TABLE tasks ADD CONSTRAINT ck_drift_nv CHECK (id > -1) NOT VALID`,
			[]string{"drift: extra constraint tasks.ck_drift_nv (not validated)"}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			tmp := dbtest.TempDatabase(t, srv, "driftmut")
			d1 := startup(t, tmp.DSN)
			rows1 := takeRows(t, d1.DB)
			d1.Close()
			tmp.Load(t, c.name, c.mutation)

			logs := dbtest.CaptureLog(t)
			d2 := startup(t, tmp.DSN) // fails the test if the start does not continue
			rows2 := takeRows(t, d2.DB)
			got := driftLines(logs())
			for _, w := range c.want {
				found := false
				for _, l := range got {
					found = found || strings.HasSuffix(l, w)
				}
				if !found {
					t.Errorf("no drift line %q in %q", w, got)
				}
			}
			if len(got) != len(c.want)+1 || !strings.Contains(got[0], "1 difference ") {
				t.Errorf("drift lines = %q, want a summary and %d line(s)", got, len(c.want))
			}
			// data digests equal those of the start before the mutation: the report changed no row
			if p := dbtest.RepeatProblems(rows1, rows2); len(p) > 0 {
				t.Errorf("the start changed %d row(s):\n  %s", len(p), strings.Join(p, "\n  "))
			}
		})
	}
}

// AC4: another major version, through the seam: one skip line and no listing query.
type countingQueryer struct {
	q catalog.Queryer
	n int
}

func (c *countingQueryer) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	c.n++
	return c.q.QueryContext(ctx, query, args...)
}

func TestDriftReportSkipsOtherMajorVersionsWithoutAListingQuery(t *testing.T) {
	srv := dbtest.RequireServer(t)
	tmp := dbtest.TempDatabase(t, srv, "driftmajor")
	d := startup(t, tmp.DSN)
	ref, err := embeddedReference()
	if err != nil {
		t.Fatal(err)
	}
	for _, major := range []int{15, 17} {
		cq := &countingQueryer{q: d.DB}
		lines := catalog.Report(context.Background(), cq, ref, catalog.Options{
			ServerMajor: func(context.Context, catalog.Queryer) (int, error) { return major, nil },
		})
		want := fmt.Sprintf("drift: report skipped (PostgreSQL %d; the reference is for PostgreSQL 16)", major)
		if len(lines) != 1 || lines[0] != want {
			t.Errorf("major %d: lines = %q", major, lines)
		}
		if cq.n != 0 {
			t.Errorf("major %d: %d queries sent, want none", major, cq.n)
		}
	}
	// through Open, with the seam of the db package
	old := driftOptions
	driftOptions.ServerMajor = func(context.Context, catalog.Queryer) (int, error) { return 15, nil }
	t.Cleanup(func() { driftOptions = old })
	logs := dbtest.CaptureLog(t)
	startup(t, tmp.DSN)
	if got := driftLines(logs()); len(got) != 1 || !strings.Contains(got[0], "report skipped (PostgreSQL 15") {
		t.Errorf("Open on another major: drift lines = %q", got)
	}
}

// AC5: nothing but object names and kinds. Rows, a default value and the password carry canaries.
func TestDriftReportIsContentFree(t *testing.T) {
	srv := dbtest.RequireServer(t)
	tmp := dbtest.TempDatabase(t, srv, "driftcanary")
	d1 := startup(t, tmp.DSN)
	if _, err := d1.Exec(`INSERT INTO companies(name, nkey) VALUES ($1, $1)`, dbtest.RowCanary+"-company"); err != nil {
		t.Fatalf("insert canary row: %v", err)
	}
	d1.Close()
	tmp.Load(t, "canary drift", `
CREATE INDEX idx_drift_canary ON companies(name) WHERE name <> '`+dbtest.RowCanary+`-pred';
ALTER TABLE companies ALTER COLUMN name SET DEFAULT '`+dbtest.RowCanary+`-default';`)
	logs := dbtest.CaptureLog(t)
	startup(t, tmp.DSN)
	lines := driftLines(logs())
	if len(lines) != 3 {
		t.Fatalf("drift lines = %q, want a summary, the extra index and the changed column", lines)
	}
	text := strings.Join(lines, "\n")
	dbtest.AssertNoSecret(t, "drift report", text)
	for _, leak := range []string{"CANARY", "-pred", "-default", "WHERE", "DEFAULT", "postgres://", "sslmode"} {
		if strings.Contains(text, leak) {
			t.Errorf("the report contains %q", leak)
		}
	}
	// every line is "drift: <kind> <name>" or a summary, and no line carries a 64-character hash
	if regexp.MustCompile(`[0-9a-f]{64}`).MatchString(text) {
		t.Error("the report contains a hash")
	}
}

// AC5: at most 50 lines, the summary and the "more" line included; the count of the rest is stated.
func TestDriftReportIsCappedAtFiftyLines(t *testing.T) {
	srv := dbtest.RequireServer(t)
	tmp := dbtest.TempDatabase(t, srv, "driftcap")
	d1 := startup(t, tmp.DSN)
	d1.Close()
	var b strings.Builder
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&b, "CREATE INDEX idx_drift_cap_%03d ON tasks(id);\n", i)
	}
	tmp.Load(t, "many extra indexes", b.String())
	logs := dbtest.CaptureLog(t)
	startup(t, tmp.DSN)
	lines := driftLines(logs())
	if len(lines) != catalog.MaxReportLines {
		t.Fatalf("%d drift lines, want %d", len(lines), catalog.MaxReportLines)
	}
	if !strings.Contains(lines[0], "120 differences") {
		t.Errorf("summary = %q", lines[0])
	}
	if want := "drift: 72 more differences not listed"; !strings.HasSuffix(lines[len(lines)-1], want) {
		t.Errorf("last line = %q, want it to end with %q", lines[len(lines)-1], want)
	}
	// exactly at the cap nothing is replaced by a "more" line: 49 differences give summary + 49 lines
	tmp.Load(t, "fewer extra indexes", func() string {
		var s strings.Builder
		for i := 49; i < 120; i++ {
			fmt.Fprintf(&s, "DROP INDEX idx_drift_cap_%03d;\n", i)
		}
		return s.String()
	}())
	logs2 := dbtest.CaptureLog(t)
	startup(t, tmp.DSN)
	lines = driftLines(logs2())
	if len(lines) != catalog.MaxReportLines || strings.Contains(lines[len(lines)-1], "more") {
		t.Errorf("49 differences: %d lines, last %q", len(lines), lines[len(lines)-1])
	}
}

// AC6: two instances start at once. The schema lock serialises them; neither start fails and neither reports
// a difference, however the two interleave.
func TestDriftReportOfConcurrentStartsHasNoFalseDifference(t *testing.T) {
	srv := dbtest.RequireServer(t)
	tmp := dbtest.TempDatabase(t, srv, "driftrace")
	logs := dbtest.CaptureLog(t)
	const n = 4
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d, err := Open(tmp.DSN)
			if err == nil {
				d.Close()
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("start %d failed (%s)", i, dbtest.AtomicErrorSummary(err))
		}
	}
	lines := driftLines(logs())
	if len(lines) != n {
		t.Fatalf("%d drift lines for %d starts: %q", len(lines), n, lines)
	}
	for _, l := range lines {
		if !driftNoneLine.MatchString(l) {
			t.Errorf("a concurrent start reported %q", l)
		}
	}
}

// Every error of the report is a warning: a server that refuses the listing does not stop the start.
func TestDriftReportErrorIsAWarning(t *testing.T) {
	srv := dbtest.RequireServer(t)
	tmp := dbtest.TempDatabase(t, srv, "drifterr")
	d := startup(t, tmp.DSN)
	ref, _ := embeddedReference()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	lines := catalog.Report(ctx, d.DB, ref, catalog.Options{})
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "drift: WARNING report failed, the start continues") {
		t.Errorf("lines = %q", lines)
	}
}

// The report is bounded: a listing that cannot finish in time ends as a warning, never as a failed start.
func TestDriftReportTimeoutIsAWarning(t *testing.T) {
	srv := dbtest.RequireServer(t)
	tmp := dbtest.TempDatabase(t, srv, "drifttimeout")
	d := startup(t, tmp.DSN)
	old := driftTimeout
	driftTimeout = time.Nanosecond
	t.Cleanup(func() { driftTimeout = old })
	logs := dbtest.CaptureLog(t)
	reportSchemaDrift(context.Background(), d.DB)
	if got := driftLines(logs()); len(got) != 1 || !strings.Contains(got[0], "drift: WARNING report failed, the start continues") {
		t.Errorf("drift lines = %q", got)
	}
}
