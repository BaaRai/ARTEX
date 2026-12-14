package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
)

// restoreInterceptFakeState backs a fake database/sql driver so the archive
// restore sanitizers can be exercised without PostgreSQL: EXISTS checks are
// answered from live (keyed "table/id", absent means the row was deleted
// while the task was archived) and the restore INSERT payload is captured
// for inspection. The foreign keys themselves live in db/schema.sql; this
// pins the Go side, that no stale id ever reaches the INSERT.
type restoreInterceptFakeState struct {
	live          map[string]bool
	existsQueries []string
	insertPayload string
}

type restoreInterceptFakeDriver struct{ state *restoreInterceptFakeState }
type restoreInterceptFakeConn struct{ driver *restoreInterceptFakeDriver }
type restoreInterceptFakeTx struct{}
type restoreInterceptFakeRows struct {
	value bool
	done  bool
}

func (d *restoreInterceptFakeDriver) Open(string) (driver.Conn, error) {
	return &restoreInterceptFakeConn{driver: d}, nil
}
func (c *restoreInterceptFakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unused")
}
func (c *restoreInterceptFakeConn) Close() error              { return nil }
func (c *restoreInterceptFakeConn) Begin() (driver.Tx, error) { return restoreInterceptFakeTx{}, nil }
func (restoreInterceptFakeTx) Commit() error                  { return nil }
func (restoreInterceptFakeTx) Rollback() error                { return nil }

func (c *restoreInterceptFakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	state := c.driver.state
	for _, table := range []string{"intercept_rules", "conversations"} {
		if strings.Contains(query, "FROM "+table+" ") {
			id, ok := args[0].Value.(int64)
			if !ok {
				return nil, fmt.Errorf("exists check arg is %T, want int64", args[0].Value)
			}
			key := fmt.Sprintf("%s/%d", table, id)
			state.existsQueries = append(state.existsQueries, key)
			return &restoreInterceptFakeRows{value: state.live[key]}, nil
		}
	}
	return nil, fmt.Errorf("unexpected query: %s", query)
}

func (c *restoreInterceptFakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if !strings.Contains(query, "INSERT INTO intercept_pending") {
		return nil, fmt.Errorf("unexpected exec: %s", query)
	}
	payload, ok := args[0].Value.(string)
	if !ok {
		return nil, fmt.Errorf("insert arg is %T, want string", args[0].Value)
	}
	c.driver.state.insertPayload = payload
	return driver.RowsAffected(1), nil
}

func (r *restoreInterceptFakeRows) Columns() []string { return []string{"exists"} }
func (r *restoreInterceptFakeRows) Close() error      { return nil }
func (r *restoreInterceptFakeRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.value
	return nil
}

var (
	restoreInterceptFake             = &restoreInterceptFakeDriver{}
	registerRestoreInterceptFakeOnce sync.Once
)

// runRestoreInterceptRowsFake restores archived intercept rows against the
// fake driver and returns the warnings plus the decoded INSERT payload rows.
func runRestoreInterceptRowsFake(t *testing.T, live map[string]bool, archived string) ([]string, []map[string]any, *restoreInterceptFakeState) {
	t.Helper()
	registerRestoreInterceptFakeOnce.Do(func() {
		sql.Register("artex_test_restore_intercept", restoreInterceptFake)
	})
	state := &restoreInterceptFakeState{live: live}
	restoreInterceptFake.state = state
	raw, err := sql.Open("artex_test_restore_intercept", "")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tx, err := raw.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	warnings, err := restoreInterceptRows(tx, json.RawMessage(archived))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if state.insertPayload != "" {
		if err := json.Unmarshal([]byte(state.insertPayload), &rows); err != nil {
			t.Fatalf("decode insert payload: %v", err)
		}
	}
	return warnings, rows, state
}

// A rule or conversation deleted while the task was archived must not brick
// the restore: the archived history rows come back with those references
// nulled (mirroring ON DELETE SET NULL for rule_id and preserving the audit
// row for conversation_id), one warning per deleted reference, while live
// references are restored untouched.
func TestRestoreInterceptRowsNullsDeletedReferences(t *testing.T) {
	archived := `[
		{"id":900,"rule_id":42,"conversation_id":7,"task_id":"5","agent_name":"worker","tool_name":"Bash","tool_input":{},"status":"denied","reason":"rule hit","decided_by":"operator"},
		{"id":901,"rule_id":42,"conversation_id":7,"task_id":"5","agent_name":"worker","tool_name":"Bash","tool_input":{},"status":"denied","reason":"rule hit","decision_source":"rule","decided_by":"operator"},
		{"id":902,"rule_id":43,"conversation_id":8,"task_id":"5","agent_name":"worker","tool_name":"Bash","tool_input":{},"status":"allowed","reason":"ok","decision_source":"rule","decided_by":"operator"},
		{"id":903,"rule_id":null,"conversation_id":null,"task_id":"5","agent_name":"worker","tool_name":"Bash","tool_input":{},"status":"allowed","reason":"ok","decision_source":"model","decided_by":""}
	]`
	live := map[string]bool{"intercept_rules/43": true, "conversations/8": true}
	warnings, rows, state := runRestoreInterceptRowsFake(t, live, archived)

	if len(rows) != 4 {
		t.Fatalf("restored %d rows, want 4: %s", len(rows), state.insertPayload)
	}
	for _, row := range rows[:2] {
		if row["rule_id"] != nil || row["conversation_id"] != nil {
			t.Fatalf("stale references restored as-is in row %v: the real INSERT would violate the foreign key", row)
		}
	}
	// The legacy row predates decision_source; nulling the deleted rule must
	// not rewrite how the decision was originally made.
	if rows[0]["decision_source"] != "rule" {
		t.Fatalf("decision_source = %v, want rule", rows[0]["decision_source"])
	}
	if rows[2]["rule_id"] != float64(43) || rows[2]["conversation_id"] != float64(8) {
		t.Fatalf("live references changed: %v", rows[2])
	}
	wantWarnings := []string{
		"intercept rule 42 has been deleted; restored approval history no longer references it",
		"conversation 7 has been deleted; restored approval history no longer references it",
	}
	if len(warnings) != len(wantWarnings) {
		t.Fatalf("warnings = %q, want %q", warnings, wantWarnings)
	}
	for i, want := range wantWarnings {
		if warnings[i] != want {
			t.Fatalf("warnings[%d] = %q, want %q", i, warnings[i], want)
		}
	}
	// Repeated references to the same deleted row cost one EXISTS check.
	wantQueries := []string{"intercept_rules/42", "conversations/7", "intercept_rules/43", "conversations/8"}
	if strings.Join(state.existsQueries, ",") != strings.Join(wantQueries, ",") {
		t.Fatalf("exists queries = %v, want %v", state.existsQueries, wantQueries)
	}
}

func TestRestoreInterceptRowsNoRows(t *testing.T) {
	warnings, rows, state := runRestoreInterceptRowsFake(t, nil, `[]`)
	if len(warnings) != 0 || len(rows) != 0 || state.insertPayload != "" {
		t.Fatalf("empty archive: warnings=%q rows=%v payload=%q", warnings, rows, state.insertPayload)
	}
}
