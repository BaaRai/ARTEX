package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func traceProbeStore(t *testing.T) (*DB, *ExplorationStore, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	id, err := d.CreateExploration("trace test", "trace test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, id) })
	store := d.Exploration(id)
	return d, store, mustIntent(t, store, "trace work")
}

func appendProbeStep(t *testing.T, store *ExplorationStore, nodeID *int64, kind, summary, detail string) int64 {
	t.Helper()
	id, err := store.AppendActivity(Activity{NodeID: nodeID, Worker: "worker", Kind: kind, Summary: summary, Detail: detail})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func compareTraceResults(t *testing.T, label string, got, want []Activity) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: got %+v, want %+v", label, got, want)
	}
}

func traceIDs(acts []Activity) []int64 {
	out := make([]int64, len(acts))
	for i := range acts {
		out[i] = acts[i].ID
	}
	return out
}

func TestTraceSearchProbeMatchesLegacy(t *testing.T) {
	_, store, intentID := traceProbeStore(t)
	// Include non-trace rows that must stay excluded, plus special literal text.
	appendProbeStep(t, store, &intentID, "thinking", "probe-needle thinking", "hidden probe-needle")
	appendProbeStep(t, store, nil, "tool_result", "probe-needle planner", "probe-needle")
	early := appendProbeStep(t, store, &intentID, "tool_result", "early probe-needle summary", "partial marker plain")
	second := appendProbeStep(t, store, &intentID, "tool_result", "plain second", "detail tail probe-needle")
	literal := appendProbeStep(t, store, &intentID, "tool_result", "literal 100%_\\ needle", "plain")
	chinese := appendProbeStep(t, store, &intentID, "tool_result", "中文关键字", "无")
	appendProbeStep(t, store, &intentID, "usage", "probe-needle usage", "")
	far := appendProbeStep(t, store, &intentID, "tool_result", "far probe-needle summary", "plain")
	sixth := appendProbeStep(t, store, &intentID, "tool_result", "sixth plain", "sixth probe-needle detail")
	seventh := appendProbeStep(t, store, &intentID, "tool_result", "seventh plain", "seventh probe-needle detail partial marker")

	otherIntent := mustIntent(t, store, "other work")
	otherRow1 := appendProbeStep(t, store, &otherIntent, "tool_result", "other probe-needle one", "plain")
	otherRow2 := appendProbeStep(t, store, &otherIntent, "tool_result", "other probe-needle two", "plain")

	queries := []struct {
		name string
		q    string
		k    int
		p    string
		want []int64
	}{
		// First batch fills K from two matches in the first P=3 candidates.
		{"early-probe", "probe-needle", 2, "3", []int64{early, second}},
		// One match in batch 1, one match in the continuation batch (P=3).
		{"detail-continuation", "detail", 2, "3", []int64{second, sixth}},
		// Literal escaping matches only candidate 3 inside the first batch.
		{"literal-probe", `100%_\`, 1, "3", []int64{literal}},
		// Chinese match is the sentinel of batch 1 and is checked at the start of batch 2.
		{"chinese-sentinel", "中文", 1, "3", []int64{chinese}},
		// Absent query runs both batches and searches the remaining rows.
		{"absent-fallback", "zzzz-no-match", 2, "3", nil},
		// One early hit plus one hit beyond 2P exercises fallback with partial matches.
		{"partial-hit-fallback", "partial marker", 2, "3", []int64{early, seventh}},
		// K > P intentionally skips probing and uses the original full query.
		{"k-greater-than-p", "probe-needle", 5, "3", []int64{early, second, far, sixth, seventh}},
	}
	for _, tc := range queries {
		t.Setenv(traceSearchProbeLimitEnv, "0")
		want, err := store.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, tc.q, tc.k, true)
		if err != nil {
			t.Fatalf("%s legacy: %v", tc.name, err)
		}
		t.Setenv(traceSearchProbeLimitEnv, tc.p)
		got, err := store.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, tc.q, tc.k, true)
		if err != nil {
			t.Fatalf("%s probe: %v", tc.name, err)
		}
		compareTraceResults(t, tc.name, got, want)
		if !slices.Equal(traceIDs(got), tc.want) {
			t.Fatalf("%s: hit ids=%v, want=%v", tc.name, traceIDs(got), tc.want)
		}
	}

	// Owner exclusion must remain identical on both paths while still returning
	// matches from another intent through the probe.
	t.Setenv(traceSearchProbeLimitEnv, "0")
	want, err := store.ActivityTraceSearchAllWithSourcesContext(context.Background(), intentID, "probe-needle", 2, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(traceSearchProbeLimitEnv, "3")
	got, err := store.ActivityTraceSearchAllWithSourcesContext(context.Background(), intentID, "probe-needle", 2, true)
	if err != nil {
		t.Fatal(err)
	}
	compareTraceResults(t, "owner-excluded", got, want)
	if len(got) != 2 || got[0].ID != otherRow1 || got[1].ID != otherRow2 {
		t.Fatalf("owner-excluded hits=%v, want [%d %d]", traceIDs(got), otherRow1, otherRow2)
	}
	for _, a := range got {
		if a.NodeID != nil && *a.NodeID == intentID {
			t.Fatalf("owner node leaked into hits: %+v", a)
		}
	}
}

func TestTraceSearchSummaryProbe(t *testing.T) {
	d, store, intent := traceProbeStore(t)
	owner := mustIntent(t, store, "owner")
	appendProbeStep(t, store, &owner, "tool_result", "hit", "")
	appendProbeStep(t, store, &intent, "thinking", "hit", "")
	appendProbeStep(t, store, nil, "tool_result", "hit", "")
	first, err := store.AppendActivity(Activity{NodeID: &intent, Kind: "tool_result", Tool: "test", IsError: true, Summary: "HIT early"})
	if err != nil {
		t.Fatal(err)
	}
	appendProbeStep(t, store, &intent, "tool_result", `100xyzX\A`, "hit")
	appendProbeStep(t, store, &intent, "usage", "hit", "")
	third := appendProbeStep(t, store, &intent, "tool_result", `100%_\A 中文`, "")
	appendProbeStep(t, store, &intent, "tool_result", "", "hit")
	fifth := appendProbeStep(t, store, &intent, "tool_result", "hit late", "")
	sixth := appendProbeStep(t, store, &intent, "tool_result", "hit later", "")

	scope := traceScope{expID: store.ID(), excludeNodeID: owner}
	for _, tc := range []struct {
		q        string
		k, calls int
		ids      []int64
	}{
		{"hit", 1, 1, []int64{first}},
		{`100%_\a`, 1, 2, []int64{third}},
		{"中文", 1, 2, []int64{third}},
		{"early", 2, 3, []int64{first}},
		{"hit", 2, 3, []int64{first, fifth}},
		{"late", 2, 3, []int64{fifth, sixth}},
		{"missing", 2, 3, nil},
		{"hit", 3, 1, []int64{first, fifth, sixth}},
	} {
		t.Run(fmt.Sprintf("%s/k=%d", tc.q, tc.k), func(t *testing.T) {
			t.Setenv(traceSearchProbeLimitEnv, "0")
			want, err := store.ActivityTraceSearchAllWithSourcesContext(t.Context(), owner, tc.q, tc.k, false)
			if err != nil || !slices.Equal(traceIDs(want), tc.ids) {
				t.Fatalf("legacy ids=%v want=%v err=%v", traceIDs(want), tc.ids, err)
			}
			t.Setenv(traceSearchProbeLimitEnv, "2")
			probed, err := store.ActivityTraceSearchAllWithSourcesContext(t.Context(), owner, tc.q, tc.k, false)
			if err != nil {
				t.Fatal(err)
			}
			compareTraceResults(t, tc.q, probed, want)

			counter := &countingTraceQueryer{inner: traceQueryFunc(func(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
				if strings.Contains(strings.ToLower(query), "detail") {
					t.Fatal("summary-only query references detail")
				}
				return d.QueryContext(ctx, query, args...)
			})}
			got, err := scope.search(t.Context(), counter, tc.q, tc.k, false, 2)
			if err != nil || counter.count != tc.calls {
				t.Fatalf("calls=%d want=%d err=%v", counter.count, tc.calls, err)
			}
			compareTraceResults(t, tc.q, got, want)
			if tc.q == `100%_\a` && !slices.Equal(counter.lastArgs, []any{store.ID(), `%100\%\_\\a%`, owner, third, 2, 1}) {
				t.Fatalf("continuation must recheck the sentinel with a literal pattern: %v", counter.lastArgs)
			}
			if tc.q == "hit" && tc.k == 2 && !slices.Equal(counter.lastArgs, []any{store.ID(), "%hit%", owner, fifth, 1}) {
				t.Fatalf("suffix must start at first unchecked id and request only remaining hits: %v", counter.lastArgs)
			}
		})
	}

	// Failure after an early match must discard that match, including on the exact suffix.
	for _, tc := range []struct {
		at  int
		err error
	}{
		{2, context.DeadlineExceeded},
		{2, context.Canceled},
		{3, errors.New("suffix failed")},
	} {
		calls := 0
		reader := traceQueryFunc(func(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
			calls++
			if calls == tc.at {
				return nil, tc.err
			}
			return d.QueryContext(ctx, query, args...)
		})
		got, err := scope.search(t.Context(), reader, "hit", 2, false, 2)
		if got != nil || !errors.Is(err, tc.err) || calls != tc.at {
			t.Fatalf("failure at %d: ids=%v err=%v calls=%d", tc.at, traceIDs(got), err, calls)
		}
	}

	// Both pages miss. The suffix yields one row before PostgreSQL fails on the next.
	calls := 0
	reader := traceQueryFunc(func(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
		calls++
		if calls == 3 {
			return d.QueryContext(ctx, `SELECT i,1,'worker','tool_result','',false,(1/(2-i))::text
				FROM generate_series(1,2) i`)
		}
		return d.QueryContext(ctx, query, args...)
	})
	got, err := scope.search(t.Context(), reader, "late", 2, false, 2)
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "22012" || got != nil {
		t.Fatalf("interrupted suffix: ids=%v err=%v", traceIDs(got), err)
	}
}

func TestTraceSearchProbeInheritedSources(t *testing.T) {
	t.Run("detail", func(t *testing.T) { testTraceSearchProbeInheritedSources(t, true) })
	t.Run("summary", func(t *testing.T) { testTraceSearchProbeInheritedSources(t, false) })
}

func testTraceSearchProbeInheritedSources(t *testing.T, detail bool) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	source1, err := d.CreateTask("probe source one", "source one", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "probe source one", d.DeleteTask(source1.ID)) })
	source2, err := d.CreateTask("probe source two", "source two", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "probe source two", d.DeleteTask(source2.ID)) })
	current, err := d.CreateTaskWithOptions("probe current", "current", TaskCreateOptions{SourceTaskIDs: []int64{source1.ID, source2.ID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "probe current task", d.DeleteTask(current.ID)) })

	s1 := d.Exploration(source1.ExplorationID)
	s2 := d.Exploration(source2.ExplorationID)
	cur := d.Exploration(current.ExplorationID)
	srcIntent1 := mustIntent(t, s1, "source one intent")
	srcIntent2 := mustIntent(t, s2, "source two intent")
	if err := s1.SetIntentState(srcIntent1, "done"); err != nil {
		t.Fatal(err)
	}
	// Keep source2's first intent non-terminal: its rows must not be inherited.
	if err := s2.SetIntentState(srcIntent2, "running"); err != nil {
		t.Fatal(err)
	}
	srcIntent2Done := mustIntent(t, s2, "source two terminal intent")
	if err := s2.SetIntentState(srcIntent2Done, "done"); err != nil {
		t.Fatal(err)
	}
	localIntent := mustIntent(t, cur, "local intent")
	appendProbeStep(t, s1, &srcIntent1, "tool_result", "source-one source-probe", "plain")
	appendProbeStep(t, cur, &localIntent, "tool_result", "local source-probe", "plain")
	appendProbeStep(t, s2, &srcIntent2, "tool_result", "source-two nonterminal source-probe", "plain")
	appendProbeStep(t, s1, &srcIntent1, "tool_result", "source-one detail", "source-probe detail tail")
	appendProbeStep(t, s2, &srcIntent2Done, "tool_result", "source-two terminal source-probe", "plain")
	appendProbeStep(t, s1, &srcIntent1, "tool_result", "source-one extra", "plain source-probe")
	lateSource := appendProbeStep(t, s1, &srcIntent1, "tool_result", "source-one later", "plain source-probe later")
	appendProbeStep(t, s2, &srcIntent2Done, "tool_result", "source-two terminal later", "plain source-probe later")

	for _, tc := range []struct {
		q     string
		k     int
		probe string
	}{
		{"source-probe", 4, "4"},
		{"source-probe", 2, "2"},
		{"source-probe", 1, "1"},
		// Source one needs the suffix, source two finds a later hit on page two.
		{"later", 1, "1"},
	} {
		t.Setenv(traceSearchProbeLimitEnv, "0")
		want, err := cur.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, tc.q, tc.k, detail)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(traceSearchProbeLimitEnv, tc.probe)
		got, err := cur.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, tc.q, tc.k, detail)
		if err != nil {
			t.Fatal(err)
		}
		compareTraceResults(t, fmt.Sprintf("sources k=%d", tc.k), got, want)
		if tc.q == "later" && (len(got) != 1 || got[0].ID != lateSource || !got[0].Inherited || got[0].SourceTaskID != source1.ID) {
			t.Fatalf("earliest inherited suffix hit: %+v", got)
		}
		var source2TerminalHits, source2NonTerminalHits int
		for _, a := range got {
			if a.Inherited && a.SourceTaskID == source2.ID && a.Summary == "source-two terminal source-probe" {
				source2TerminalHits++
			}
			if a.Summary == "source-two nonterminal source-probe" {
				source2NonTerminalHits++
			}
		}
		if source2NonTerminalHits != 0 {
			t.Fatalf("non-terminal source leaked: %+v", got)
		}
		if tc.k == 4 && source2TerminalHits != 1 {
			t.Fatalf("terminal second source missing from probe merge: %+v", got)
		}
	}

	t.Run("shared snapshot", func(t *testing.T) {
		t.Setenv(traceSearchProbeLimitEnv, "4")
		local := appendProbeStep(t, cur, &localIntent, "tool_result", "snapshot local", "")
		linked := appendProbeStep(t, s2, &srcIntent2Done, "tool_result", "snapshot linked", "")
		reader, pid := openSingleConnectionTestDB(t, testDSN(t))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		search := func() ([]Activity, error) {
			return reader.Exploration(current.ExplorationID).ActivityTraceSearchAllWithSourcesContext(ctx, 0, "snapshot", 4, detail)
		}

		// Block source discovery after the local search fixes the snapshot.
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, "LOCK TABLE task_relations IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		var hits []Activity
		done := make(chan error, 1)
		go func() {
			var err error
			hits, err = search()
			done <- err
		}()
		if err := waitForBackendBlock(d, pid, done); err != nil {
			t.Fatal(err)
		}
		// One commit changes both the source list and a still-linked source.
		if _, err := tx.ExecContext(ctx, "DELETE FROM task_relations WHERE task_id=$1 AND source_task_id=$2", current.ID, source2.ID); err != nil {
			t.Fatal(err)
		}
		var late int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO activity (exploration_id,node_id,kind,summary)
			VALUES ($1,$2,'tool_result','snapshot late') RETURNING id`, s1.ID(), srcIntent1).Scan(&late); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil || !slices.Equal(traceIDs(hits), []int64{local, linked}) {
			t.Fatalf("in-flight search: ids=%v err=%v, want [%d %d]", traceIDs(hits), err, local, linked)
		}
		if next, err := search(); err != nil || !slices.Equal(traceIDs(next), []int64{local, late}) {
			t.Fatalf("next search: ids=%v err=%v, want [%d %d]", traceIDs(next), err, local, late)
		}
	})
}

type traceQueryFunc func(context.Context, string, ...any) (*sql.Rows, error)

func (f traceQueryFunc) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return f(ctx, query, args...)
}

type countingTraceQueryer struct {
	inner    contextQuerier
	count    int
	lastArgs []any
}

func (c *countingTraceQueryer) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	c.count++
	c.lastArgs = args
	return c.inner.QueryContext(ctx, query, args...)
}

func TestTraceSearchProbeQueryCountAndSnapshot(t *testing.T) {
	d, store, intentID := traceProbeStore(t)
	appendProbeStep(t, store, &intentID, "tool_result", "count-needle one", "plain")
	appendProbeStep(t, store, &intentID, "tool_result", "plain two", "plain")
	appendProbeStep(t, store, &intentID, "tool_result", "count-needle three", "plain")
	appendProbeStep(t, store, &intentID, "tool_result", "plain four", "plain")
	fifth := appendProbeStep(t, store, &intentID, "tool_result", "plain five", "one")
	appendProbeStep(t, store, &intentID, "tool_result", "plain six", "one")

	// Continuation reaches the second batch and stops when K is filled: 2 SQL calls.
	scope := traceScope{expID: store.ID()}
	counter := &countingTraceQueryer{inner: d}
	got, err := scope.search(t.Context(), counter, "count-needle", 2, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	if counter.count != 2 || len(got) != 2 || got[0].Summary != "count-needle one" || got[1].Summary != "count-needle three" {
		t.Fatalf("continuation count=%d hits=%+v", counter.count, got)
	}
	// A match only after the second batch forces the exact fallback: 3 SQL calls.
	counter = &countingTraceQueryer{inner: d}
	got, err = scope.search(t.Context(), counter, "five", 2, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	if counter.count != 3 || len(got) != 1 {
		t.Fatalf("fallback count=%d hits=%v", counter.count, traceIDs(got))
	}
	// The exact query must include the first unchecked row, skip both
	// expensive detail batches and only request the remaining match.
	counter = &countingTraceQueryer{inner: d}
	got, err = scope.search(t.Context(), counter, "one", 2, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	if counter.count != 3 || !slices.Equal(counter.lastArgs, []any{store.ID(), "%one%", fifth, 1}) ||
		len(got) != 2 || got[0].Summary != "count-needle one" || got[1].ID != fifth {
		t.Fatalf("fallback count=%d args=%v hits=%v", counter.count, counter.lastArgs, traceIDs(got))
	}

	// A concurrent insert between batches must not be visible in a
	// repeatable-read transaction snapshot, even after fallback.
	tx, err := d.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	oldMaxConns := d.Stats().MaxOpenConnections
	t.Cleanup(func() { d.SetMaxOpenConns(oldMaxConns) })
	d.SetMaxOpenConns(2)
	var insertedID int64
	var snapshotCalls int
	wrapper := traceQueryFunc(func(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
		snapshotCalls++
		if snapshotCalls == 2 {
			insertedID = appendProbeStep(t, store, &intentID, "tool_result", "count-needle concurrent", "plain")
		}
		return tx.QueryContext(ctx, query, args...)
	})
	got, err = scope.search(t.Context(), wrapper, "concurrent", 2, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	if insertedID == 0 {
		t.Fatal("concurrent insert callback did not run")
	}
	for _, a := range got {
		if a.ID == insertedID {
			t.Fatalf("snapshot leaked concurrent insert %d: %v", insertedID, traceIDs(got))
		}
	}
	if err := tx.Rollback(); err != nil && err != sql.ErrTxDone {
		t.Fatal(err)
	}

	// One pooled connection is enough because every query in the probe path
	// uses the same transaction.
	t.Setenv(traceSearchProbeLimitEnv, "2")
	d.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := store.ActivityTraceSearchAllWithSourcesContext(ctx, 0, "count-needle", 2, true); err != nil {
		t.Fatalf("single connection search: %v", err)
	}
}

func TestTraceSearchProbeLimitParsing(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"", 2048},
		{"0", 0},
		{"2048", 2048},
		{"8192", 8192},
		{"-1", 0},
		{"8193", 0},
		{"abc", 0},
	} {
		t.Setenv(traceSearchProbeLimitEnv, tc.raw)
		if got := traceSearchProbeLimit(); got != tc.want {
			t.Fatalf("probe limit %q = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestTraceSearchProbeCancellationReleasesConnection(t *testing.T) {
	t.Run("detail", func(t *testing.T) { testTraceSearchProbeCancellation(t, true) })
	t.Run("summary", func(t *testing.T) { testTraceSearchProbeCancellation(t, false) })
}

func testTraceSearchProbeCancellation(t *testing.T, detail bool) {
	d, store, intentID := traceProbeStore(t)
	for i := range 5 {
		appendProbeStep(t, store, &intentID, "tool_result", fmt.Sprintf("plain %d", i), "plain")
	}
	t.Setenv(traceSearchProbeLimitEnv, "2")
	// Wait for this reader's backend, even when PostgreSQL query tracking is off.
	reader, pid := openSingleConnectionTestDB(t, testDSN(t))
	search := reader.Exploration(store.ID()).ActivityTraceSearchAllWithSourcesContext

	// Hold an ACCESS EXCLUSIVE lock so the real all-sources search blocks in
	// PostgreSQL on its first query; then cancel its context and verify the
	// production transaction path releases the connection for the next search.
	lockTx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback()
	if _, err := lockTx.Exec(`LOCK TABLE activity IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		hits, searchErr := search(ctx, 0, "anything", 2, detail)
		if hits != nil {
			searchErr = fmt.Errorf("canceled search returned hits %v", traceIDs(hits))
		}
		done <- searchErr
	}()
	if err := waitForBackendBlock(d, pid, done); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled search error=%v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled search did not return")
	}
	if !detail {
		timeoutCtx, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer stop()
		hits, err := search(timeoutCtx, 0, "plain", 2, false)
		if hits != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked summary probe: hits=%v err=%v", traceIDs(hits), err)
		}
	}
	if err := lockTx.Rollback(); err != nil && err != sql.ErrTxDone {
		t.Fatal(err)
	}
	qctx, cancelQ := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelQ()
	hits, err := search(qctx, 0, "plain", 2, detail)
	if err != nil || len(hits) != 2 || hits[0].Summary != "plain 0" || hits[1].Summary != "plain 1" {
		t.Fatalf("search after cancellation: hits=%+v err=%v", hits, err)
	}
}
