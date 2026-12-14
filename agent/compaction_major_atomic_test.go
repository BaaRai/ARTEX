package agent

// Regression tests for #1452: major compaction must not supersede a stale
// digest before its replacement block has been compressed. One provider
// failure used to retire the old digest, write no replacement, and strand
// the members below both retry thresholds (minor needs 20 uncovered cold
// nodes, major needs 8 active digests), so cold history silently vanished
// from the planner overview.
//
// No PostgreSQL needed: a fake database/sql driver serves one stale active
// digest (99) covering cold nodes 10 and 11 and records every write and
// transaction boundary in order, interleaved with provider calls.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type majorFakeState struct {
	mu     sync.Mutex
	events []string // compress / begin / exec:<kind> / insert-digest / commit / rollback, in order
	execs  []string // normalized write statements, in order
}

func (s *majorFakeState) record(event string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event)
}

func (s *majorFakeState) snapshot() (events, execs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.events...), append([]string{}, s.execs...)
}

type majorFakeConnector struct{ state *majorFakeState }

func (c majorFakeConnector) Connect(context.Context) (driver.Conn, error) {
	return &majorFakeConn{state: c.state}, nil
}
func (c majorFakeConnector) Driver() driver.Driver { return majorFakeDriver{} }

type majorFakeDriver struct{}

func (majorFakeDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("use majorFakeConnector")
}

type majorFakeConn struct{ state *majorFakeState }

func (c *majorFakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported by fake")
}
func (c *majorFakeConn) Close() error              { return nil }
func (c *majorFakeConn) Begin() (driver.Tx, error) { return c.begin() }
func (c *majorFakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return c.begin()
}
func (c *majorFakeConn) begin() (driver.Tx, error) {
	c.state.record("begin")
	return majorFakeTx{state: c.state}, nil
}

type majorFakeTx struct{ state *majorFakeState }

func (tx majorFakeTx) Commit() error   { tx.state.record("commit"); return nil }
func (tx majorFakeTx) Rollback() error { tx.state.record("rollback"); return nil }

func majorNodeRow(id int64, kind, payload, state string) []driver.Value {
	return []driver.Value{id, kind, []byte(payload), int64(0), state, "", "", "", "", time.Unix(0, 0)}
}

func (c *majorFakeConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	q := strings.Join(strings.Fields(query), " ")
	switch {
	case strings.Contains(q, "INSERT INTO exploration_nodes"):
		c.state.record("insert-digest")
		return &majorFakeRows{cols: []string{"id"}, rows: [][]driver.Value{{int64(1000)}}}, nil
	case strings.Contains(q, "SELECT round_no"):
		return &majorFakeRows{cols: []string{"round_no"}, rows: [][]driver.Value{{int64(100)}}}, nil
	case strings.Contains(q, "cold_since_round"):
		return &majorFakeRows{cols: []string{"id", "cold_since_round"}, rows: [][]driver.Value{
			{int64(10), int64(1)}, {int64(11), int64(1)},
		}}, nil
	case strings.Contains(q, "content_version"):
		return &majorFakeRows{cols: []string{"id", "content_version"}, rows: [][]driver.Value{
			{int64(10), int64(1)}, {int64(11), int64(1)}, {int64(99), int64(1)},
		}}, nil
	case strings.Contains(q, "kind=$2 AND state=$3"): // ActiveDigests: stale digest 99
		return &majorFakeRows{cols: make([]string, 10), rows: [][]driver.Value{
			majorNodeRow(99, db.KindDigest,
				`{"body":"old","signature":"stale-signature","generation":1,"member_ids":{"facts":[11],"intents":[10]},"anchor_ids":[]}`,
				db.StateDigestActive),
		}}, nil
	case strings.Contains(q, "FROM exploration_edges"):
		return &majorFakeRows{cols: []string{"src_id", "rel", "dst_id"}, rows: [][]driver.Value{
			{int64(10), db.RelYields, int64(11)},
			{int64(99), db.RelCovers, int64(10)},
			{int64(99), db.RelCovers, int64(11)},
		}}, nil
	case strings.Contains(q, "FROM exploration_nodes"): // Nodes(allRows)
		return &majorFakeRows{cols: make([]string, 10), rows: [][]driver.Value{
			majorNodeRow(10, db.KindIntent, `{"summary":"Scan /api/login"}`, "done"),
			majorNodeRow(11, db.KindFact, `{"summary":"Login returns 401"}`, "confirmed"),
			majorNodeRow(99, db.KindDigest, `{"body":"old","signature":"stale-signature","generation":1}`, db.StateDigestActive),
		}}, nil
	default:
		return nil, errors.New("unexpected query in fake: " + q)
	}
}

func (c *majorFakeConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	q := strings.Join(strings.Fields(query), " ")
	kind := "exec"
	switch {
	case strings.HasPrefix(q, "DELETE FROM exploration_edges"):
		kind = "exec:delete-covers"
	case strings.HasPrefix(q, "UPDATE exploration_nodes SET state="):
		kind = "exec:supersede"
	case strings.HasPrefix(q, "INSERT INTO exploration_edges"):
		kind = "exec:insert-covers"
	}
	c.state.mu.Lock()
	c.state.events = append(c.state.events, kind)
	c.state.execs = append(c.state.execs, q)
	c.state.mu.Unlock()
	return driver.RowsAffected(1), nil
}

type majorFakeRows struct {
	cols []string
	rows [][]driver.Value
	n    int
}

func (r *majorFakeRows) Columns() []string { return r.cols }
func (r *majorFakeRows) Close() error      { return nil }
func (r *majorFakeRows) Next(dest []driver.Value) error {
	if r.n >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.n])
	r.n++
	return nil
}

type majorFakeProvider struct {
	llm.Provider // any call other than Complete fails the test
	state        *majorFakeState
	err          error
}

func (p majorFakeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.state.record("compress")
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Consolidated summary (#10,#11).")}}
	return msg, "end_turn", llm.Usage{}, nil
}

func runMajorWithFake(t *testing.T, provErr error) (events, execs []string) {
	t.Helper()
	state := &majorFakeState{}
	raw := sql.OpenDB(majorFakeConnector{state: state})
	raw.SetMaxOpenConns(1)
	defer raw.Close()
	ts := (&db.DB{DB: raw}).Exploration(1)
	c := NewCompactor(majorFakeProvider{state: state, err: provErr}, "test-model")
	c.major(context.Background(), ts)
	return state.snapshot()
}

func TestMajorCompactionCompressFailureLeavesDigestsUntouched(t *testing.T) {
	events, execs := runMajorWithFake(t, errors.New("provider: status 429"))
	if len(execs) != 0 {
		t.Fatalf("failed major wrote to the store: execs=%v events=%v; stale digest must stay active so the next round retries", execs, events)
	}
	for _, e := range events {
		if e != "compress" {
			t.Fatalf("failed major event %q in %v; want compression attempts only, no transaction and no writes", e, events)
		}
	}
	if len(events) == 0 {
		t.Fatal("provider was never called; the regrouped block should have been compressed")
	}
}

func TestMajorCompactionReplacesDigestsAtomicallyAfterCompress(t *testing.T) {
	events, execs := runMajorWithFake(t, nil)

	compressAt, beginAt := -1, -1
	begins, commits, rollbacks := 0, 0, 0
	for i, e := range events {
		switch e {
		case "compress":
			if compressAt < 0 {
				compressAt = i
			}
		case "begin":
			begins++
			if beginAt < 0 {
				beginAt = i
			}
		case "commit":
			commits++
		case "rollback":
			rollbacks++
		}
	}
	if compressAt < 0 || beginAt < 0 || compressAt > beginAt {
		t.Fatalf("compression must finish before any write transaction opens: events=%v", events)
	}
	if begins != 1 || commits != 1 || rollbacks != 0 {
		t.Fatalf("supersede and insert must share one committed transaction: begins=%d commits=%d rollbacks=%d events=%v",
			begins, commits, rollbacks, events)
	}
	if events[len(events)-1] != "commit" {
		t.Fatalf("last event should be the commit: events=%v", events)
	}
	want := map[string]int{
		"exec:delete-covers": 1,
		"exec:supersede":     1,
		"insert-digest":      1,
		"exec:insert-covers": 2, // members 10 and 11
	}
	for _, e := range events {
		if _, ok := want[e]; ok {
			want[e]--
		}
	}
	for e, left := range want {
		if left != 0 {
			t.Fatalf("event %q count off by %d: events=%v execs=%v", e, left, events, execs)
		}
	}
}
