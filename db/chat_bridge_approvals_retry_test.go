package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// captureDriver records every query and answers with no rows, so the SQL
// shape of a statement can be pinned without PostgreSQL.
type captureDriver struct{ queries *[]string }
type captureConn struct{ queries *[]string }
type captureRows struct{ cols []string }

func (d captureDriver) Open(string) (driver.Conn, error) { return captureConn{d.queries}, nil }
func (captureConn) Prepare(string) (driver.Stmt, error)  { return nil, errors.New("unused") }
func (captureConn) Close() error                         { return nil }
func (captureConn) Begin() (driver.Tx, error)            { return nil, errors.New("unused") }
func (c captureConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	*c.queries = append(*c.queries, query)
	return &captureRows{cols: []string{"id"}}, nil
}

func (r *captureRows) Columns() []string         { return r.cols }
func (r *captureRows) Close() error              { return nil }
func (r *captureRows) Next([]driver.Value) error { return io.EOF }

var registerCaptureDriverOnce sync.Once

// TestChatBridgeApprovalRetrySQLShape pins the re-arm guards in the two
// statements that decide whether a push may be retried: ToPush must offer a
// send-failed pair again (bounded by attempts and backoff), and Create must
// re-arm only a never-delivered row, rotating the nonce. Create re-checks
// every eligibility condition ToPush applied (request still pending,
// backoff passed, attempts remain) in its own WHERE, so a caller holding a
// stale ToPush listing cannot re-claim a row that stopped being eligible
// after the listing was read.
func TestChatBridgeApprovalRetrySQLShape(t *testing.T) {
	var queries []string
	registerCaptureDriverOnce.Do(func() {
		sql.Register("artex_test_capture", captureDriver{&queries})
	})
	raw, err := sql.Open("artex_test_capture", "")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	d := &DB{DB: raw}
	ctx := context.Background()

	if _, err := d.ChatBridgeApprovalsToPush(ctx, "telegram", []string{"100"}, false, 10); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.CreateChatBridgeApproval(ctx, "telegram", "100", 1, "hash", "text", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(queries) != 2 {
		t.Fatalf("captured %d queries, want 2", len(queries))
	}
	toPush, create := queries[0], queries[1]
	for _, want := range []string{"closed_by='send-failed'", "message_id=''", "send_attempts <", "closed_at <"} {
		if !strings.Contains(toPush, want) {
			t.Errorf("ToPush query missing %q:\n%s", want, toPush)
		}
	}
	for _, want := range []string{"DO UPDATE", "nonce_hash=EXCLUDED.nonce_hash", "closed_at=NULL", "closed_by=''", "send_attempts=chat_bridge_approvals.send_attempts+1", "closed_by='send-failed'", "message_id=''", "chat_bridge_approvals.send_attempts < $7", "chat_bridge_approvals.closed_at < NOW() - ($8 * INTERVAL '1 second')", "EXISTS (SELECT 1 FROM intercept_pending p WHERE p.id=chat_bridge_approvals.pending_id AND p.status='pending')", "FROM intercept_pending p WHERE p.id=$3 AND p.status='pending' FOR SHARE OF p"} {
		if !strings.Contains(create, want) {
			t.Errorf("Create query missing %q:\n%s", want, create)
		}
	}
}

// TestChatBridgeApprovalSendFailedRetry covers the retry of a push that was
// never delivered: it is offered again after the backoff, re-armed with a
// rotated nonce, and stops at the attempt cap. Spent, expired, decided and
// delivered rows are never resurrected.
func TestChatBridgeApprovalSendFailedRetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approvals-retry"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge approval retry", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetChatBridgeTask(ctx, kind, "100", "private", task.ID); err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(task.ID, 10)
	newPending := func() int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, taskID, "worker-1", "bash", []byte(`{}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	toPushHas := func(pending int64) bool {
		t.Helper()
		got, err := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range got {
			if p.PendingID == pending {
				return true
			}
		}
		return false
	}
	// age moves a closed row past the retry backoff.
	age := func(id int64) {
		t.Helper()
		if _, err := d.Exec(`UPDATE chat_bridge_approvals SET closed_at=NOW()-INTERVAL '1 minute', created_at=NOW()-INTERVAL '10 minutes' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	create := func(pending int64, hash string) (int64, bool) {
		t.Helper()
		id, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, hash, "text", time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return id, created
	}

	// A send that failed is offered again after the backoff, not before.
	retry := newPending()
	id, created := create(retry, "retry-hash-1")
	if !created {
		t.Fatal("first create not created")
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, id, "send-failed"); err != nil || !ok {
		t.Fatalf("close send-failed = %v %v", ok, err)
	}
	if toPushHas(retry) {
		t.Fatal("send-failed pair offered again inside the backoff")
	}
	// A stale caller that listed the pair before this failure still cannot
	// re-claim it inside the backoff: Create re-checks the backoff itself.
	if _, created := create(retry, "retry-hash-stale"); created {
		t.Fatal("send-failed row re-armed inside the backoff by a stale caller")
	}
	age(id)
	if !toPushHas(retry) {
		t.Fatal("send-failed pair not offered again after the backoff")
	}
	// Re-arming keeps the row, rotates the nonce and counts the attempt.
	id2, created := create(retry, "retry-hash-2")
	if !created || id2 != id {
		t.Fatalf("re-arm = id %d created %v, want id %d created true", id2, created, id)
	}
	var nonceHash string
	var attempts int
	var fresh bool
	if err := d.QueryRow(`SELECT nonce_hash, send_attempts, closed_at IS NULL AND created_at > NOW()-INTERVAL '1 minute' FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&nonceHash, &attempts, &fresh); err != nil {
		t.Fatal(err)
	}
	if nonceHash != "retry-hash-2" || attempts != 2 || !fresh {
		t.Fatalf("re-armed row: nonce %q attempts %d fresh %v", nonceHash, attempts, fresh)
	}
	// Only the rotated nonce can be spent.
	if err := d.SetChatBridgeApprovalMessage(ctx, id, "m-retry"); err != nil {
		t.Fatal(err)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-retry", "retry-hash-1", "u", br.ConfigVersion); err != nil || a != nil {
		t.Fatalf("press with pre-retry nonce = %+v %v", a, err)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-retry", "retry-hash-2", "u", br.ConfigVersion); err != nil || a == nil {
		t.Fatalf("press with rotated nonce = %+v %v", a, err)
	}

	// Retries stop at the attempt cap.
	capped := newPending()
	capID, _ := create(capped, "cap-hash-1")
	for attempt := 2; attempt <= chatBridgeApprovalMaxSendAttempts; attempt++ {
		if ok, err := d.CloseChatBridgeApproval(ctx, capID, "send-failed"); err != nil || !ok {
			t.Fatalf("close attempt %d = %v %v", attempt-1, ok, err)
		}
		age(capID)
		if !toPushHas(capped) {
			t.Fatalf("attempt %d not offered", attempt)
		}
		if _, created := create(capped, "cap-hash-"+strconv.Itoa(attempt)); !created {
			t.Fatalf("attempt %d not re-armed", attempt)
		}
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, capID, "send-failed"); err != nil || !ok {
		t.Fatalf("close final attempt = %v %v", ok, err)
	}
	age(capID)
	if toPushHas(capped) {
		t.Fatal("pair offered again past the attempt cap")
	}
	// Nor can a stale caller re-claim it past the cap directly.
	if _, created := create(capped, "cap-hash-stale"); created {
		t.Fatal("send-failed row re-armed past the attempt cap by a stale caller")
	}

	// A send-failed row whose request was decided after the listing is not
	// re-armed either, even once the backoff has passed.
	decided := newPending()
	decidedID, _ := create(decided, "decided-hash-1")
	if ok, err := d.CloseChatBridgeApproval(ctx, decidedID, "send-failed"); err != nil || !ok {
		t.Fatalf("close decided send-failed = %v %v", ok, err)
	}
	age(decidedID)
	if err := d.DecideInterceptPending(decided, "allowed"); err != nil {
		t.Fatal(err)
	}
	if toPushHas(decided) {
		t.Fatal("decided pair offered again")
	}
	if _, created := create(decided, "decided-hash-stale"); created {
		t.Fatal("send-failed row re-armed after the request was decided")
	}

	// Rows that were delivered, decided, expired or spent never come back,
	// and neither does a send-failed row that has a message id.
	for _, c := range []struct {
		name    string
		prepare func(id int64, pending int64)
	}{
		{"decided", func(id, _ int64) {
			_ = d.SetChatBridgeApprovalMessage(ctx, id, "m-decided")
			_, _ = d.CloseChatBridgeApproval(ctx, id, "decided")
		}},
		{"expired", func(id, _ int64) {
			_ = d.SetChatBridgeApprovalMessage(ctx, id, "m-expired")
			_, _ = d.CloseChatBridgeApproval(ctx, id, "expired")
		}},
		{"spent", func(id, _ int64) {
			_ = d.SetChatBridgeApprovalMessage(ctx, id, "m-spent")
			if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-spent", "hash-spent", "u", br.ConfigVersion); err != nil || a == nil {
				t.Fatalf("spend = %+v %v", a, err)
			}
		}},
		{"send-failed with message", func(id, _ int64) {
			_ = d.SetChatBridgeApprovalMessage(ctx, id, "m-delivered")
			_, _ = d.CloseChatBridgeApproval(ctx, id, "send-failed")
		}},
	} {
		pending := newPending()
		rowID, _ := create(pending, "hash-"+strings.Fields(c.name)[0])
		c.prepare(rowID, pending)
		age(rowID)
		if toPushHas(pending) {
			t.Errorf("%s pair offered again", c.name)
		}
		if _, created := create(pending, "hash-again-"+strings.Fields(c.name)[0]); created {
			t.Errorf("%s row resurrected by create", c.name)
		}
	}
}

// TestChatBridgeApprovalFirstClaimAfterDecision covers the initial claim
// path: a request that already has a recorded decision before any push row
// exists must not be claimed, so no approval buttons are sent for a request
// that was already denied or allowed elsewhere. A request that is still
// pending stays claimable.
func TestChatBridgeApprovalFirstClaimAfterDecision(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approvals-first-claim"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	if _, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100"}}, false); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge approval first claim", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetChatBridgeTask(ctx, kind, "100", "private", task.ID); err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(task.ID, 10)
	newPending := func() int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, taskID, "worker-1", "bash", []byte(`{}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}

	for _, decision := range []string{"denied", "allowed"} {
		pending := newPending()
		if err := d.DecideInterceptPending(pending, decision); err != nil {
			t.Fatal(err)
		}
		id, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-"+decision, "text", time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if created {
			t.Errorf("first claim after %s decision created row %d, want no claim", decision, id)
		}
		var rows int
		if err := d.QueryRow(`SELECT count(*) FROM chat_bridge_approvals WHERE kind=$1 AND pending_id=$2`, kind, pending).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != 0 {
			t.Errorf("first claim after %s decision left %d approval rows, want 0", decision, rows)
		}
	}

	// A request that is still pending is claimed as before.
	pending := newPending()
	if _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-pending", "text", time.Now().Add(time.Hour)); err != nil || !created {
		t.Fatalf("first claim of pending request = created %v err %v, want created true", created, err)
	}
}
