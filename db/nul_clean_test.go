package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"testing"
)

type nulCaptureCall struct {
	query string
	args  []any
}

type nulCaptureConnector struct {
	calls []nulCaptureCall
}

func (c *nulCaptureConnector) Connect(context.Context) (driver.Conn, error) {
	return &nulCaptureConn{c: c}, nil
}
func (c *nulCaptureConnector) Driver() driver.Driver { return nil }

type nulCaptureConn struct{ c *nulCaptureConnector }

func (c *nulCaptureConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *nulCaptureConn) Close() error                        { return nil }
func (c *nulCaptureConn) Begin() (driver.Tx, error)           { return &nulCaptureTx{}, nil }
func (c *nulCaptureConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &nulCaptureTx{}, nil
}
func (c *nulCaptureConn) record(query string, args []driver.NamedValue) {
	vals := make([]any, len(args))
	for i, a := range args {
		vals[i] = a.Value
	}
	c.c.calls = append(c.c.calls, nulCaptureCall{query: query, args: vals})
}
func (c *nulCaptureConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.record(query, args)
	return driver.RowsAffected(1), nil
}
func (c *nulCaptureConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.record(query, args)
	switch {
	case strings.Contains(query, "RETURNING id"):
		return &nulCaptureRows{cols: []string{"id"}, rows: [][]driver.Value{{int64(1)}}}, nil
	case strings.Contains(query, "SELECT exploration_id"):
		return &nulCaptureRows{cols: []string{"exploration_id"}, rows: [][]driver.Value{{int64(1)}}}, nil
	case strings.Contains(query, "SELECT evidence_version,report_evidence_version"):
		return &nulCaptureRows{cols: []string{"evidence_version", "report_evidence_version"}, rows: [][]driver.Value{{int64(1), int64(1)}}}, nil
	case strings.Contains(query, "COALESCE(MAX(position)+1,0)"):
		return &nulCaptureRows{cols: []string{"pos"}, rows: [][]driver.Value{{int64(0)}}}, nil
	case strings.Contains(query, "COALESCE(payload->>'summary','')"):
		return &nulCaptureRows{cols: []string{"summary"}, rows: [][]driver.Value{{"ab"}}}, nil
	default:
		return &nulCaptureRows{cols: []string{"ok"}}, nil
	}
}

type nulCaptureTx struct{}

func (nulCaptureTx) Commit() error   { return nil }
func (nulCaptureTx) Rollback() error { return nil }

type nulCaptureRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *nulCaptureRows) Columns() []string { return r.cols }
func (r *nulCaptureRows) Close() error      { return nil }
func (r *nulCaptureRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestNulCleanAcrossNodeDreamerAndFindingWrites(t *testing.T) {
	capConn := &nulCaptureConnector{}
	d := &DB{DB: sql.OpenDB(capConn)}
	t.Cleanup(func() { _ = d.Close() })

	// 1. addNodeContext must strip \u0000 from jsonb payload and raw NUL from origin.
	if _, err := d.Exploration(1).AddNodeContext(context.Background(), KindFact, map[string]any{"summary": "a\x00b"}, 5, "confirmed", "work\x00er", nil); err != nil {
		t.Fatal(err)
	}
	// 2. insertDreamerWritebacks must strip \u0000 from jsonb payload.
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	wbs := []DreamerWriteback{{Kind: KindFact, Payload: map[string]any{"summary": "d\x00e"}}}
	if err := insertDreamerWritebacks(context.Background(), tx, 1, wbs, make([]int64, len(wbs))); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// 3. RecordFindingTx must strip raw NUL bytes from text args and \u0000 from payload.
	tx2, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	in := RecordFindingInput{
		ExplorationID:       1,
		VulnClass:           "sqli\x00",
		Name:                "name\x00x",
		Severity:            "high\x00",
		Summary:             "sum\x00mary",
		Evidence:            "ev\x00idence",
		Worker:              "w\x001",
		Counterevidence:     "ce\x001",
		ConfidenceRationale: "cr\x001",
	}
	if _, err := RecordFindingTx(context.Background(), tx2, in, nil); err != nil {
		_ = tx2.Rollback()
		t.Fatal(err)
	}
	if err := tx2.Commit(); err != nil {
		t.Fatal(err)
	}

	foundNodeInserts := 0
	foundFindingInserts := 0
	for _, call := range capConn.calls {
		if strings.Contains(call.query, "INSERT INTO exploration_nodes") {
			foundNodeInserts++
			for i, arg := range call.args {
				s, ok := arg.(string)
				if !ok {
					continue
				}
				if strings.Contains(s, "\\u0000") || strings.ContainsRune(s, 0) {
					t.Fatalf("exploration_nodes arg %d still contains NUL: %q", i, s)
				}
			}
		}
		if strings.Contains(call.query, "INSERT INTO findings(") {
			foundFindingInserts++
			for i, arg := range call.args {
				s, ok := arg.(string)
				if !ok {
					continue
				}
				if strings.ContainsRune(s, 0) {
					t.Fatalf("findings arg %d still contains raw NUL: %q", i, s)
				}
			}
		}
	}
	if foundNodeInserts != 3 {
		t.Fatalf("expected 3 exploration_nodes inserts, got %d", foundNodeInserts)
	}
	if foundFindingInserts != 1 {
		t.Fatalf("expected 1 findings insert, got %d", foundFindingInserts)
	}

	// 4. Intent deduplication must use the cleaned summary ("a\x00b" matches existing "ab").
	tx3, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	dupWBs := []DreamerWriteback{{Kind: KindIntent, Payload: map[string]any{"summary": "a\x00b"}}}
	dupIDs := make([]int64, len(dupWBs))
	if err := insertDreamerWritebacks(context.Background(), tx3, 1, dupWBs, dupIDs); err != nil {
		_ = tx3.Rollback()
		t.Fatal(err)
	}
	_ = tx3.Commit()
	if dupIDs[0] != 0 {
		t.Fatalf("expected duplicate NUL-bearing intent to be skipped, got node ID %d", dupIDs[0])
	}

	// 5. addFindingTrafficTx must clean item.Ref.Note before binding insert.
	beforeCalls := len(capConn.calls)
	tx4, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	snap := TrafficEvidenceSnapshot{SourceTrafficID: "t1", Method: "GET", URL: "https://example.test/"}
	snap.ID = TrafficSnapshotID(snap)
	prep := []PreparedTrafficEvidence{{
		Ref:      TrafficRef{TrafficID: "t1", Role: "supporting", Note: "n\x00ote"},
		Snapshot: snap,
	}}
	if err := addFindingTrafficTx(context.Background(), tx4, 1, prep, nil); err != nil {
		_ = tx4.Rollback()
		t.Fatal(err)
	}
	_ = tx4.Commit()
	foundBindingInsert := false
	for _, call := range capConn.calls[beforeCalls:] {
		if strings.Contains(call.query, "INSERT INTO finding_traffic_bindings") {
			foundBindingInsert = true
			if note, ok := call.args[3].(string); !ok || note != "note" {
				t.Fatalf("finding_traffic_bindings note = %q, want %q", call.args[3], "note")
			}
		}
	}
	if !foundBindingInsert {
		t.Fatal("expected finding_traffic_bindings insert")
	}
}
