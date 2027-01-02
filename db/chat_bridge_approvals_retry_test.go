package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"
)

// captureDriver records every query and answers with no rows, so the SQL
// shape of a statement can be pinned without PostgreSQL.
type captureDriver struct{ queries *[]string }
type captureConnector struct{ queries *[]string }
type captureConn struct{ queries *[]string }
type captureRows struct{ cols []string }
type captureResult struct{}

func (d captureDriver) Open(string) (driver.Conn, error) { return captureConn{d.queries}, nil }
func (c captureConnector) Connect(context.Context) (driver.Conn, error) {
	return captureConn{c.queries}, nil
}
func (c captureConnector) Driver() driver.Driver        { return captureDriver{c.queries} }
func (captureConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (captureConn) Close() error                        { return nil }
func (captureConn) Begin() (driver.Tx, error)           { return captureTx{}, nil }

type captureTx struct{}

func (captureTx) Commit() error                    { return nil }
func (captureTx) Rollback() error                  { return nil }
func (captureResult) LastInsertId() (int64, error) { return 0, nil }
func (captureResult) RowsAffected() (int64, error) { return 1, nil }
func (c captureConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	*c.queries = append(*c.queries, query)
	return &captureRows{cols: []string{"id", "send_attempts"}}, nil
}
func (c captureConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	*c.queries = append(*c.queries, query)
	return captureResult{}, nil
}

func (r *captureRows) Columns() []string         { return r.cols }
func (r *captureRows) Close() error              { return nil }
func (r *captureRows) Next([]driver.Value) error { return io.EOF }

// TestChatBridgeApprovalRetrySQLShape pins the re-arm guards in the two
// statements that decide whether a push may be retried: ToPush must offer a
// send-failed pair again (bounded by attempts, backoff and any wait the
// chat service asked for), and Create must re-arm only a never-delivered
// row, rotating the nonce. Create re-checks every eligibility condition
// ToPush applied (request still pending, backoff and requested wait
// passed, attempts remain) in its own WHERE, so a caller holding a stale
// ToPush listing cannot re-claim a row that stopped being eligible after
// the listing was read. The close is scoped to the observed attempt, so a
// stale close listing cannot close a row re-armed in the meantime, and the
// close listing carries that attempt. Each invocation gets its own capture
// connector, so repeated runs (-count=2) do not share a queries slice.
func TestChatBridgeApprovalRetrySQLShape(t *testing.T) {
	var queries []string
	raw := sql.OpenDB(captureConnector{&queries})
	defer raw.Close()
	d := &DB{DB: raw}
	ctx := context.Background()

	if _, err := d.ChatBridgeApprovalsToPush(ctx, "telegram", []string{"100"}, false, 10); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := d.CreateChatBridgeApproval(ctx, "telegram", "100", 1, "hash", "text", time.Now().Add(time.Hour), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ChatBridgeApprovalsToClose(ctx, "telegram", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CloseChatBridgeApproval(ctx, 1, 1, "send-failed", time.Minute, "", false); err != nil {
		t.Fatal(err)
	}
	if err := d.SetChatBridgeApprovalMessage(ctx, 1, 1, "m1"); err != nil {
		t.Fatal(err)
	}
	if recorded, err := d.RecordChatBridgeApprovalRetryAfter(ctx, "telegram", "identity", 1, 1, time.Minute); err != nil || !recorded {
		t.Fatal(err)
	}
	// The capture driver answers no rows, so the cooldown read reports no
	// deadline; only its SQL shape is pinned here.
	if until, err := d.ChatBridgeApprovalCooldown(ctx, "telegram", "identity"); err != nil || !until.IsZero() {
		t.Fatalf("cooldown read against capture driver = %v %v, want zero", until, err)
	}
	if len(queries) != 8 {
		t.Fatalf("captured %d queries, want 8", len(queries))
	}
	toPush, create, toClose, closeQ, setQ, recordBridgeQ, recordRowQ, cooldownQ := queries[0], queries[1], queries[2], queries[3], queries[4], queries[5], queries[6], queries[7]
	for _, want := range []string{"closed_by='send-failed'", "message_id=''", "a.send_attempts - a.send_attempts_refunded < $5", "closed_at <", "a.send_retry_at IS NULL OR a.send_retry_at <= NOW()"} {
		if !strings.Contains(toPush, want) {
			t.Errorf("ToPush query missing %q:\n%s", want, toPush)
		}
	}
	for _, want := range []string{"DO UPDATE", "nonce_hash=EXCLUDED.nonce_hash", "closed_at=NULL", "closed_by=''", "send_retry_at=NULL", "send_attempts=chat_bridge_approvals.send_attempts+1", "closed_by='send-failed'", "message_id=''", "chat_bridge_approvals.send_attempts - chat_bridge_approvals.send_attempts_refunded < $7", "chat_bridge_approvals.closed_at < NOW() - ($8 * INTERVAL '1 second')", "chat_bridge_approvals.send_retry_at IS NULL OR chat_bridge_approvals.send_retry_at <= NOW()", "EXISTS (SELECT 1 FROM intercept_pending p WHERE p.id=chat_bridge_approvals.pending_id AND p.status='pending')", "JOIN chat_bridges b ON b.kind=$1 AND b.enabled AND b.config_version=$9", "WHERE p.id=$3 AND p.status='pending' AND (b.approval_cooldown_until IS NULL OR b.approval_cooldown_until <= NOW()) FOR SHARE OF p, b", "EXISTS (SELECT 1 FROM chat_bridges b WHERE b.kind=chat_bridge_approvals.kind AND (b.approval_cooldown_until IS NULL OR b.approval_cooldown_until <= NOW()))", "RETURNING id, send_attempts"} {
		if !strings.Contains(create, want) {
			t.Errorf("Create query missing %q:\n%s", want, create)
		}
	}
	if !strings.Contains(toClose, "a.send_attempts") {
		t.Errorf("ToClose query missing %q:\n%s", "a.send_attempts", toClose)
	}
	// A send-failed close must not land on a row whose message id is
	// already stored, and storing a message id must not land on a closed
	// row: either order of the store and the stale-send sweep leaves the
	// delivered buttons usable or the push retryable, never dead.
	for _, want := range []string{"send_attempts=$3", "send_retry_at=CASE WHEN $4 > 0", "ELSE send_retry_at END", "NOT ($2 = 'send-failed' AND message_id <> '')"} {
		if !strings.Contains(closeQ, want) {
			t.Errorf("Close query missing %q:\n%s", want, closeQ)
		}
	}
	for _, want := range []string{"send_attempts=$2", "closed_at IS NULL"} {
		if !strings.Contains(setQ, want) {
			t.Errorf("SetMessage query missing %q:\n%s", want, setQ)
		}
	}
	// The rate-limit wait is recorded before the close, so an interrupted
	// close cannot lose it. The bridge-wide deadline lives on the bridge
	// row, fenced by the configuration identity, so a replaced bot
	// neither inherits nor restores it and archiving the refused row's
	// task cannot delete it. The refused row keeps its own wait scoped
	// to the observed attempt only, with no open-row predicate: the
	// stale-send sweep may have closed that attempt during the send, and
	// the wait must still land. A close without a wait keeps the
	// recorded one (pinned above).
	for _, want := range []string{"UPDATE chat_bridges", "approval_cooldown_until=GREATEST", "approval_cooldown_identity=$2", "config_identity IN ('', $2)"} {
		if !strings.Contains(recordBridgeQ, want) {
			t.Errorf("RecordRetryAfter bridge query missing %q:\n%s", want, recordBridgeQ)
		}
	}
	for _, want := range []string{"send_retry_at=GREATEST", "send_attempts=$2", "send_attempts_refunded=send_attempts_refunded + CASE WHEN send_attempt_refunded <> $2"} {
		if !strings.Contains(recordRowQ, want) {
			t.Errorf("RecordRetryAfter row query missing %q:\n%s", want, recordRowQ)
		}
	}
	if strings.Contains(recordRowQ, "closed_at IS NULL") {
		t.Errorf("RecordRetryAfter row query must not require an open row:\n%s", recordRowQ)
	}
	for _, want := range []string{"approval_cooldown_until FROM chat_bridges", "kind=$1", "approval_cooldown_identity=$2", "approval_cooldown_until > NOW()"} {
		if !strings.Contains(cooldownQ, want) {
			t.Errorf("Cooldown query missing %q:\n%s", want, cooldownQ)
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
	create := func(pending int64, hash string) (int64, int, bool) {
		t.Helper()
		id, attempts, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, hash, "text", time.Now().Add(time.Hour), br.ConfigVersion)
		if err != nil {
			t.Fatal(err)
		}
		return id, attempts, created
	}

	// A send that failed is offered again after the backoff, not before.
	retry := newPending()
	id, attempts, created := create(retry, "retry-hash-1")
	if !created || attempts != 1 {
		t.Fatalf("first create = attempts %d created %v", attempts, created)
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, id, attempts, "send-failed", 0, "", false); err != nil || !ok {
		t.Fatalf("close send-failed = %v %v", ok, err)
	}
	if toPushHas(retry) {
		t.Fatal("send-failed pair offered again inside the backoff")
	}
	// A stale caller that listed the pair before this failure still cannot
	// re-claim it inside the backoff: Create re-checks the backoff itself.
	if _, _, created := create(retry, "retry-hash-stale"); created {
		t.Fatal("send-failed row re-armed inside the backoff by a stale caller")
	}
	age(id)
	if !toPushHas(retry) {
		t.Fatal("send-failed pair not offered again after the backoff")
	}
	// Re-arming keeps the row, rotates the nonce and counts the attempt.
	id2, attempts2, created := create(retry, "retry-hash-2")
	if !created || id2 != id || attempts2 != 2 {
		t.Fatalf("re-arm = id %d attempts %d created %v, want id %d attempts 2 created true", id2, attempts2, created, id)
	}
	var nonceHash string
	var storedAttempts int
	var fresh bool
	if err := d.QueryRow(`SELECT nonce_hash, send_attempts, closed_at IS NULL AND created_at > NOW()-INTERVAL '1 minute' FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&nonceHash, &storedAttempts, &fresh); err != nil {
		t.Fatal(err)
	}
	if nonceHash != "retry-hash-2" || storedAttempts != 2 || !fresh {
		t.Fatalf("re-armed row: nonce %q attempts %d fresh %v", nonceHash, storedAttempts, fresh)
	}
	// Only the rotated nonce can be spent.
	if err := d.SetChatBridgeApprovalMessage(ctx, id, attempts2, "m-retry"); err != nil {
		t.Fatal(err)
	}
	// A stale closer that listed the row on its first attempt cannot close
	// the re-armed retry: the close is scoped to the observed attempt, so
	// the delivered buttons stay usable instead of being marked send-failed
	// with a message stored and never retried.
	if ok, err := d.CloseChatBridgeApproval(ctx, id, attempts, "send-failed", 0, "", false); err != nil || ok {
		t.Fatalf("stale close of re-armed row = %v %v, want false", ok, err)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-retry", "retry-hash-1", "u", br.ConfigVersion); err != nil || a != nil {
		t.Fatalf("press with pre-retry nonce = %+v %v", a, err)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-retry", "retry-hash-2", "u", br.ConfigVersion); err != nil || a == nil {
		t.Fatalf("press with rotated nonce = %+v %v", a, err)
	}

	// Retries stop at the attempt cap.
	capped := newPending()
	capID, _, _ := create(capped, "cap-hash-1")
	for attempt := 2; attempt <= chatBridgeApprovalMaxSendAttempts; attempt++ {
		if ok, err := d.CloseChatBridgeApproval(ctx, capID, attempt-1, "send-failed", 0, "", false); err != nil || !ok {
			t.Fatalf("close attempt %d = %v %v", attempt-1, ok, err)
		}
		age(capID)
		if !toPushHas(capped) {
			t.Fatalf("attempt %d not offered", attempt)
		}
		if _, _, created := create(capped, "cap-hash-"+strconv.Itoa(attempt)); !created {
			t.Fatalf("attempt %d not re-armed", attempt)
		}
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, capID, chatBridgeApprovalMaxSendAttempts, "send-failed", 0, "", false); err != nil || !ok {
		t.Fatalf("close final attempt = %v %v", ok, err)
	}
	age(capID)
	if toPushHas(capped) {
		t.Fatal("pair offered again past the attempt cap")
	}
	// Nor can a stale caller re-claim it past the cap directly.
	if _, _, created := create(capped, "cap-hash-stale"); created {
		t.Fatal("send-failed row re-armed past the attempt cap by a stale caller")
	}

	// A send-failed row whose request was decided after the listing is not
	// re-armed either, even once the backoff has passed.
	decided := newPending()
	decidedID, decidedAttempts, _ := create(decided, "decided-hash-1")
	if ok, err := d.CloseChatBridgeApproval(ctx, decidedID, decidedAttempts, "send-failed", 0, "", false); err != nil || !ok {
		t.Fatalf("close decided send-failed = %v %v", ok, err)
	}
	age(decidedID)
	if err := d.DecideInterceptPending(decided, "allowed"); err != nil {
		t.Fatal(err)
	}
	if toPushHas(decided) {
		t.Fatal("decided pair offered again")
	}
	if _, _, created := create(decided, "decided-hash-stale"); created {
		t.Fatal("send-failed row re-armed after the request was decided")
	}

	// Rows that were delivered, decided, expired or spent never come back,
	// and neither does a send-failed row that has a message id.
	for _, c := range []struct {
		name    string
		prepare func(id int64, pending int64)
	}{
		{"decided", func(id, _ int64) {
			_ = d.SetChatBridgeApprovalMessage(ctx, id, 1, "m-decided")
			_, _ = d.CloseChatBridgeApproval(ctx, id, 1, "decided", 0, "", false)
		}},
		{"expired", func(id, _ int64) {
			_ = d.SetChatBridgeApprovalMessage(ctx, id, 1, "m-expired")
			_, _ = d.CloseChatBridgeApproval(ctx, id, 1, "expired", 0, "", false)
		}},
		{"spent", func(id, _ int64) {
			_ = d.SetChatBridgeApprovalMessage(ctx, id, 1, "m-spent")
			if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-spent", "hash-spent", "u", br.ConfigVersion); err != nil || a == nil {
				t.Fatalf("spend = %+v %v", a, err)
			}
		}},
		{"send-failed with message", func(id, _ int64) {
			_ = d.SetChatBridgeApprovalMessage(ctx, id, 1, "m-delivered")
			_, _ = d.CloseChatBridgeApproval(ctx, id, 1, "send-failed", 0, "", false)
		}},
	} {
		pending := newPending()
		rowID, _, _ := create(pending, "hash-"+strings.Fields(c.name)[0])
		c.prepare(rowID, pending)
		age(rowID)
		if toPushHas(pending) {
			t.Errorf("%s pair offered again", c.name)
		}
		if _, _, created := create(pending, "hash-again-"+strings.Fields(c.name)[0]); created {
			t.Errorf("%s row resurrected by create", c.name)
		}
	}

	// The stale-send sweep lists by age, so it can hold a row whose send
	// landed and whose message id was stored after the listing was read.
	// A send-failed close must refuse that row and leave the delivered
	// buttons pressable.
	delivered := newPending()
	deliveredID, deliveredAttempts, _ := create(delivered, "delivered-hash-1")
	if err := d.SetChatBridgeApprovalMessage(ctx, deliveredID, deliveredAttempts, "m-delivered-late"); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, deliveredID, deliveredAttempts, "send-failed", 0, "", false); err != nil || ok {
		t.Fatalf("send-failed close of delivered row = %v %v, want false", ok, err)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-delivered-late", "delivered-hash-1", "u", br.ConfigVersion); err != nil || a == nil {
		t.Fatalf("press after refused send-failed close = %+v %v", a, err)
	}

	// The other order: the sweep closes the row as send-failed before a
	// stalled store lands. The store must refuse the closed row and leave
	// message_id empty, so the retry path re-pushes instead of the
	// delivered buttons sitting dead on a closed row.
	lateStore := newPending()
	lateID, lateAttempts, _ := create(lateStore, "late-store-hash-1")
	if ok, err := d.CloseChatBridgeApproval(ctx, lateID, lateAttempts, "send-failed", 0, "", false); err != nil || !ok {
		t.Fatalf("close before late store = %v %v", ok, err)
	}
	if err := d.SetChatBridgeApprovalMessage(ctx, lateID, lateAttempts, "m-late-store"); !errors.Is(err, ErrChatBridgeApprovalNotStored) {
		t.Fatalf("store into closed row = %v, want ErrChatBridgeApprovalNotStored", err)
	}
	var storedID string
	if err := d.QueryRow(`SELECT message_id FROM chat_bridge_approvals WHERE id=$1`, lateID).Scan(&storedID); err != nil || storedID != "" {
		t.Fatalf("message_id after refused store = %q %v, want empty", storedID, err)
	}
	age(lateID)
	if !toPushHas(lateStore) {
		t.Fatal("late-store pair not offered again for retry")
	}

	// A send refused with a requested wait (Telegram retry_after) is not
	// retried before the wait ends, even once the fixed backoff has passed,
	// so the attempt budget is not burned while the service rate-limits.
	limited := newPending()
	limitedID, limitedAttempts, _ := create(limited, "limited-hash-1")
	if ok, err := d.CloseChatBridgeApproval(ctx, limitedID, limitedAttempts, "send-failed", time.Hour, "", false); err != nil || !ok {
		t.Fatalf("close rate-limited send-failed = %v %v", ok, err)
	}
	age(limitedID)
	if toPushHas(limited) {
		t.Fatal("rate-limited pair offered again before the requested wait ended")
	}
	if _, _, created := create(limited, "limited-hash-stale"); created {
		t.Fatal("rate-limited row re-armed before the requested wait ended")
	}
	if _, err := d.Exec(`UPDATE chat_bridge_approvals SET send_retry_at=NOW()-INTERVAL '1 minute' WHERE id=$1`, limitedID); err != nil {
		t.Fatal(err)
	}
	if !toPushHas(limited) {
		t.Fatal("rate-limited pair not offered again after the requested wait")
	}
	if _, _, created := create(limited, "limited-hash-2"); !created {
		t.Fatal("rate-limited row not re-armed after the requested wait")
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
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100"}}, false)
	if err != nil {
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
		id, _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-"+decision, "text", time.Now().Add(time.Hour), br.ConfigVersion)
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
	if _, _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-pending", "text", time.Now().Add(time.Hour), br.ConfigVersion); err != nil || !created {
		t.Fatalf("first claim of pending request = created %v err %v, want created true", created, err)
	}
}

// TestChatBridgeApprovalStaleConfigClaim covers the claim-side config
// guard and the recorded rate-limit wait: a claim under a superseded
// config_version (chat removed, bridge disabled, share_text turned off
// after the tick read its snapshot) creates and re-arms nothing, a wait
// recorded before an interrupted close survives the stale-send sweep and
// is read back as the bridge-wide cooldown, a wait recorded after the
// sweep already closed the attempt still lands, the deadline survives
// the refused row being deleted with its task, replacing the bot token
// clears the recorded wait so the new bot is not held back by the old
// bot's rate limit, a late wait from the replaced bot restores nothing,
// and an overlapping save of the already-current bot, stale reset flag
// and all, does not erase its wait.
func TestChatBridgeApprovalStaleConfigClaim(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approvals-stale-config"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"A"}`), AllowedChats: []string{"100"}, ShareText: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge approval stale config", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetChatBridgeTask(ctx, kind, "100", "private", task.ID); err != nil {
		t.Fatal(err)
	}
	pending, err := d.CreateInterceptPending(0, 0, strconv.FormatInt(task.ID, 10), "worker-1", "bash", []byte(`{}`), "ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })

	// The operator turns share_text off after the tick read br: the claim
	// under the old version must not send under the old configuration.
	next, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"A"}`), AllowedChats: []string{"100"}, ShareText: false}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-stale-cfg", "text", time.Now().Add(time.Hour), br.ConfigVersion); err != nil || created {
		t.Fatalf("stale-config claim = created %v err %v, want no claim", created, err)
	}
	id, attempts, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-current-cfg", "text", time.Now().Add(time.Hour), next.ConfigVersion)
	if err != nil || !created {
		t.Fatalf("current-config claim = created %v err %v", created, err)
	}

	identityA, err := ChatBridgeConfigIdentity(kind, []byte(`{"bot_token":"A"}`))
	if err != nil {
		t.Fatal(err)
	}
	identityB, err := ChatBridgeConfigIdentity(kind, []byte(`{"bot_token":"B"}`))
	if err != nil {
		t.Fatal(err)
	}
	cooldown := func(identity string) time.Time {
		t.Helper()
		until, err := d.ChatBridgeApprovalCooldown(ctx, kind, identity)
		if err != nil {
			t.Fatal(err)
		}
		return until
	}

	// The stale-send sweep closes the attempt during the send, before
	// the rate-limit wait is recorded. The wait must still land, on the
	// bridge row and on the refused row, or the pair is released early
	// and a replacement server claims other deliveries during the limit.
	if ok, err := d.CloseChatBridgeApproval(ctx, id, attempts, "send-failed", 0, "", false); err != nil || !ok {
		t.Fatalf("sweep close = %v %v", ok, err)
	}
	if recorded, err := d.RecordChatBridgeApprovalRetryAfter(ctx, kind, identityA, id, attempts, 10*time.Minute); err != nil || !recorded {
		t.Fatalf("record after sweep close = recorded %v err %v", recorded, err)
	}
	if until := cooldown(identityA); time.Until(until) < 9*time.Minute {
		t.Fatalf("cooldown recorded after sweep close = %v, want about 10 minutes out", until)
	}
	var rowWait bool
	if err := d.QueryRow(`SELECT send_retry_at > NOW() + INTERVAL '9 minutes' FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&rowWait); err != nil || !rowWait {
		t.Fatalf("row wait recorded after sweep close = %v %v, want set", rowWait, err)
	}

	// Archiving the task cascades to its approval rows. The bridge-wide
	// deadline lives on the bridge row, so deleting the refused row
	// does not remove the only durable copy other tasks rely on.
	if _, err := d.Exec(`DELETE FROM chat_bridge_approvals WHERE kind=$1`, kind); err != nil {
		t.Fatal(err)
	}
	if until := cooldown(identityA); time.Until(until) < 9*time.Minute {
		t.Fatalf("cooldown after approval rows deleted = %v, want about 10 minutes out", until)
	}

	// Replacing the bot token clears the recorded wait in the same save,
	// so the new bot is not held back by the old bot's limit.
	replaced, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"B"}`), AllowedChats: []string{"100"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if until := cooldown(identityA); !until.IsZero() {
		t.Fatalf("old bot cooldown after token replacement = %v, want none", until)
	}
	if until := cooldown(identityB); !until.IsZero() {
		t.Fatalf("new bot cooldown after token replacement = %v, want none", until)
	}

	// A late refusal from the replaced bot restores nothing: neither the
	// bridge-wide deadline nor a wait on the row it was sending.
	id, attempts, created, err = d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-replacement-bot", "text", time.Now().Add(time.Hour), replaced.ConfigVersion)
	if err != nil || !created {
		t.Fatalf("replacement bot claim = created %v err %v", created, err)
	}
	if recorded, err := d.RecordChatBridgeApprovalRetryAfter(ctx, kind, identityA, id, attempts, 10*time.Minute); err != nil || recorded {
		t.Fatalf("record from replaced bot = recorded %v err %v, want not recorded", recorded, err)
	}
	if until := cooldown(identityB); !until.IsZero() {
		t.Fatalf("cooldown restored by replaced bot = %v, want none", until)
	}
	if err := d.QueryRow(`SELECT send_retry_at IS NOT NULL FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&rowWait); err != nil || rowWait {
		t.Fatalf("row wait restored by replaced bot = %v %v, want unset", rowWait, err)
	}

	// The current bot records its own wait. An overlapping save that
	// read token A and submits token B again, reset flag set, must not
	// erase it: B is already current, so nothing was replaced.
	if recorded, err := d.RecordChatBridgeApprovalRetryAfter(ctx, kind, identityB, id, attempts, 10*time.Minute); err != nil || !recorded {
		t.Fatalf("record from current bot = recorded %v err %v", recorded, err)
	}
	if _, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"B"}`), AllowedChats: []string{"100"}}, true); err != nil {
		t.Fatal(err)
	}
	if until := cooldown(identityB); time.Until(until) < 9*time.Minute {
		t.Fatalf("cooldown after overlapping save of current bot = %v, want about 10 minutes out", until)
	}
	if err := d.QueryRow(`SELECT send_retry_at > NOW() + INTERVAL '9 minutes' FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&rowWait); err != nil || !rowWait {
		t.Fatalf("row wait after overlapping save of current bot = %v %v, want set", rowWait, err)
	}
}

// TestChatBridgeApprovalClaimLocksBridge covers the claim against a save
// in flight: the claim share-locks the bridge row, so a save that
// commits while the claim is being decided refuses the claim instead of
// the claim reading the old config_version from its snapshot and sending
// under a configuration the operator just replaced.
func TestChatBridgeApprovalClaimLocksBridge(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approvals-claim-lock"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"A"}`), AllowedChats: []string{"100"}, ShareText: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge approval claim lock", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetChatBridgeTask(ctx, kind, "100", "private", task.ID); err != nil {
		t.Fatal(err)
	}
	pending, err := d.CreateInterceptPending(0, 0, strconv.FormatInt(task.ID, 10), "worker-1", "bash", []byte(`{}`), "ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })

	// A save is in flight, uncommitted: share_text off, version bumped.
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE chat_bridges SET config_version=config_version+1, share_text=false WHERE kind=$1`, kind); err != nil {
		t.Fatal(err)
	}
	type claimResult struct {
		created bool
		err     error
	}
	done := make(chan claimResult, 1)
	go func() {
		_, _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-claim-lock", "text", time.Now().Add(time.Hour), br.ConfigVersion)
		done <- claimResult{created, err}
	}()
	select {
	case res := <-done:
		_ = tx.Rollback()
		t.Fatalf("claim completed (created %v, err %v) while the save was uncommitted", res.created, res.err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	res := <-done
	if res.err != nil || res.created {
		t.Fatalf("claim after save commit = created %v err %v, want no claim", res.created, res.err)
	}
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM chat_bridge_approvals WHERE kind=$1 AND pending_id=$2`, kind, pending).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("approval rows after refused claim = %d %v, want 0", rows, err)
	}
}

// TestChatBridgeApprovalClaimRechecksCooldown covers the claim against a
// bridge pause a peer instance records while this instance is between its
// cooldown read and its claim: the claim re-checks the recorded pause
// under the bridge share lock it already holds, so a pause that commits
// while the claim waits on that lock refuses the claim. Both a first
// claim and a retry re-arm are refused, and neither spends an attempt.
func TestChatBridgeApprovalClaimRechecksCooldown(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approvals-cooldown-claim"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"A"}`), AllowedChats: []string{"100"}, ShareText: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := ChatBridgeConfigIdentity(kind, []byte(`{"bot_token":"A"}`))
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge approval cooldown claim", "", nil, 0, 0)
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
	fresh := newPending()
	retry := newPending()

	// The retry pair already failed once and is past its backoff, so only
	// the bridge pause can refuse its re-arm below.
	retryID, attempts, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", retry, "hash-cooldown-retry-1", "text", time.Now().Add(time.Hour), br.ConfigVersion)
	if err != nil || !created || attempts != 1 {
		t.Fatalf("first retry-pair claim = created %v attempts %d err %v", created, attempts, err)
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, retryID, attempts, "send-failed", 0, "", false); err != nil || !ok {
		t.Fatalf("close retry pair = %v %v", ok, err)
	}
	if _, err := d.Exec(`UPDATE chat_bridge_approvals SET closed_at=NOW()-INTERVAL '1 minute', send_retry_at=NULL WHERE id=$1`, retryID); err != nil {
		t.Fatal(err)
	}

	// claimUnderPeerPause runs a claim while a peer transaction holds the
	// bridge row with a 60s pause written but uncommitted, then commits
	// the pause. The claim must wait on the bridge lock and then refuse.
	claimUnderPeerPause := func(pending int64, hash string) {
		t.Helper()
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`UPDATE chat_bridges SET approval_cooldown_until=NOW()+INTERVAL '60 seconds', approval_cooldown_identity=$2 WHERE kind=$1`, kind, identity); err != nil {
			t.Fatal(err)
		}
		type claimResult struct {
			created bool
			err     error
		}
		done := make(chan claimResult, 1)
		go func() {
			_, _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, hash, "text", time.Now().Add(time.Hour), br.ConfigVersion)
			done <- claimResult{created, err}
		}()
		select {
		case res := <-done:
			_ = tx.Rollback()
			t.Fatalf("claim of pending %d completed (created %v, err %v) while the pause was uncommitted", pending, res.created, res.err)
		case <-time.After(500 * time.Millisecond):
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		res := <-done
		if res.err != nil || res.created {
			t.Fatalf("claim of pending %d after pause commit = created %v err %v, want no claim", pending, res.created, res.err)
		}
		// A claim against the now-committed pause is refused at once too.
		if _, _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, hash+"-again", "text", time.Now().Add(time.Hour), br.ConfigVersion); err != nil || created {
			t.Fatalf("claim of pending %d during committed pause = created %v err %v, want no claim", pending, created, err)
		}
		if _, err := d.Exec(`UPDATE chat_bridges SET approval_cooldown_until=NULL, approval_cooldown_identity='' WHERE kind=$1`, kind); err != nil {
			t.Fatal(err)
		}
	}

	claimUnderPeerPause(fresh, "hash-cooldown-fresh")
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM chat_bridge_approvals WHERE kind=$1 AND pending_id=$2`, kind, fresh).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("approval rows for refused first claim = %d %v, want 0", rows, err)
	}

	claimUnderPeerPause(retry, "hash-cooldown-retry-2")
	var closedBy string
	if err := d.QueryRow(`SELECT send_attempts, closed_by FROM chat_bridge_approvals WHERE id=$1`, retryID).Scan(&attempts, &closedBy); err != nil || attempts != 1 || closedBy != "send-failed" {
		t.Fatalf("retry row after refused re-arm = attempts %d closed_by %q err %v, want 1 send-failed", attempts, closedBy, err)
	}

	// With no pause in force both claims go through, so the refusals
	// above were the pause and nothing else.
	if _, _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", fresh, "hash-cooldown-fresh-ok", "text", time.Now().Add(time.Hour), br.ConfigVersion); err != nil || !created {
		t.Fatalf("first claim after pause cleared = created %v err %v", created, err)
	}
	if _, attempts, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", retry, "hash-cooldown-retry-ok", "text", time.Now().Add(time.Hour), br.ConfigVersion); err != nil || !created || attempts != 2 {
		t.Fatalf("re-arm after pause cleared = created %v attempts %d err %v", created, attempts, err)
	}
}

// TestChatBridgeApprovalRefusedAttemptNotSpent covers the attempt budget
// of a refused or never-sent claim and the wait clearing of a bot
// replacement that keeps its approval rows: a rate-limited send waits
// without spending one of the five attempts, so even a refusal on the
// fifth claim is re-armed once the wait passes; replacing the bot clears
// the per-row wait of a row that stays in place; and a close that lands
// after the replacement does not restore the old bot's wait.
func TestChatBridgeApprovalRefusedAttemptNotSpent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approvals-refused"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"A"}`), AllowedChats: []string{"100"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge approval refused", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetChatBridgeTask(ctx, kind, "100", "private", task.ID); err != nil {
		t.Fatal(err)
	}
	pending, err := d.CreateInterceptPending(0, 0, strconv.FormatInt(task.ID, 10), "worker-1", "bash", []byte(`{}`), "ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })
	identityA, err := ChatBridgeConfigIdentity(kind, []byte(`{"bot_token":"A"}`))
	if err != nil {
		t.Fatal(err)
	}
	age := func(id int64) {
		t.Helper()
		if _, err := d.Exec(`UPDATE chat_bridge_approvals SET closed_at=NOW()-INTERVAL '1 minute', send_retry_at=NULL WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE chat_bridges SET approval_cooldown_until=NULL WHERE kind=$1`, kind); err != nil {
			t.Fatal(err)
		}
	}
	// Four ordinary failures spend four attempts.
	id, attempts, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-refused-1", "text", time.Now().Add(time.Hour), br.ConfigVersion)
	if err != nil || !created {
		t.Fatalf("first claim = created %v err %v", created, err)
	}
	for attempt := 1; attempt < chatBridgeApprovalMaxSendAttempts; attempt++ {
		if ok, err := d.CloseChatBridgeApproval(ctx, id, attempt, "send-failed", 0, "", false); err != nil || !ok {
			t.Fatalf("close attempt %d = %v %v", attempt, ok, err)
		}
		age(id)
		var reCreated bool
		id, attempts, reCreated, err = d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-refused-next", "text", time.Now().Add(time.Hour), br.ConfigVersion)
		if err != nil || !reCreated {
			t.Fatalf("re-arm attempt %d = created %v err %v", attempt+1, reCreated, err)
		}
	}
	if attempts != chatBridgeApprovalMaxSendAttempts {
		t.Fatalf("attempts = %d, want %d", attempts, chatBridgeApprovalMaxSendAttempts)
	}
	// The fifth claim is refused with a requested wait. The refusal must
	// not spend the last attempt: once the wait passes the pair is
	// offered and re-armed again.
	if recorded, err := d.RecordChatBridgeApprovalRetryAfter(ctx, kind, identityA, id, attempts, 10*time.Minute); err != nil || !recorded {
		t.Fatalf("record fifth refusal = recorded %v err %v", recorded, err)
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, id, attempts, "send-failed", 0, identityA, true); err != nil || !ok {
		t.Fatalf("close fifth refusal = %v %v", ok, err)
	}
	age(id)
	pushes, err := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, 50)
	if err != nil {
		t.Fatal(err)
	}
	offered := false
	for _, p := range pushes {
		offered = offered || p.PendingID == pending
	}
	if !offered {
		t.Fatal("pair refused on its fifth claim not offered again after the wait")
	}
	id, attempts, created, err = d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-refused-6", "text", time.Now().Add(time.Hour), br.ConfigVersion)
	if err != nil || !created {
		t.Fatalf("re-arm after fifth refusal = created %v err %v", created, err)
	}

	// The current bot records a wait on the row, then the operator
	// replaces the bot while the approval row stays in place: the save
	// clears the per-row wait, so the replacement is not held back.
	if recorded, err := d.RecordChatBridgeApprovalRetryAfter(ctx, kind, identityA, id, attempts, 10*time.Minute); err != nil || !recorded {
		t.Fatalf("record wait before replacement = recorded %v err %v", recorded, err)
	}
	if _, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"B"}`), AllowedChats: []string{"100"}}, true); err != nil {
		t.Fatal(err)
	}
	var rowWait bool
	if err := d.QueryRow(`SELECT send_retry_at IS NOT NULL FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&rowWait); err != nil || rowWait {
		t.Fatalf("row wait after bot replacement = %v %v, want cleared", rowWait, err)
	}
	// The refused send's close lands after the replacement, still
	// carrying the old bot's wait: it must not restore the wait for the
	// replacement bot.
	if ok, err := d.CloseChatBridgeApproval(ctx, id, attempts, "send-failed", 10*time.Minute, identityA, true); err != nil || !ok {
		t.Fatalf("late close after replacement = %v %v", ok, err)
	}
	if err := d.QueryRow(`SELECT send_retry_at IS NOT NULL FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&rowWait); err != nil || rowWait {
		t.Fatalf("row wait restored by late close = %v %v, want cleared", rowWait, err)
	}

	// A claim abandoned before anything was sent, because a save bumped
	// the version between claim and send, is refunded the same way: the
	// pair keeps its remaining attempt instead of a harmless save
	// spending it. The row is at six claims with two refunds, so one
	// spent attempt remains.
	age(id)
	current, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"B"}`), AllowedChats: []string{"100"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	id, attempts, created, err = d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-abandoned", "text", time.Now().Add(time.Hour), current.ConfigVersion)
	if err != nil || !created {
		t.Fatalf("claim before abandon = created %v err %v", created, err)
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, id, attempts, "send-failed", 0, "", true); err != nil || !ok {
		t.Fatalf("abandon close = %v %v", ok, err)
	}
	age(id)
	pushes, err = d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, 50)
	if err != nil {
		t.Fatal(err)
	}
	offered = false
	for _, p := range pushes {
		offered = offered || p.PendingID == pending
	}
	if !offered {
		t.Fatal("pair abandoned on its last spent attempt not offered again")
	}
}

// TestChatBridgeSaveClearsWaitCommittedUnderLock covers the replacement
// save against a rate-limit record in flight: the record transaction
// holds the bridge lock and commits its per-row wait while the save
// waits. The save must still clear that wait for the replacement bot,
// which needs the previous identity read before the upsert and a fresh
// snapshot for the clear, not one statement whose parts may run in any
// order against the snapshot taken before the lock wait.
func TestChatBridgeSaveClearsWaitCommittedUnderLock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-save-clears-wait"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"A"}`), AllowedChats: []string{"100"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge save clears wait", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetChatBridgeTask(ctx, kind, "100", "private", task.ID); err != nil {
		t.Fatal(err)
	}
	pending, err := d.CreateInterceptPending(0, 0, strconv.FormatInt(task.ID, 10), "worker-1", "bash", []byte(`{}`), "ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })
	id, _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-save-lock", "text", time.Now().Add(time.Hour), br.ConfigVersion)
	if err != nil || !created {
		t.Fatalf("claim = created %v err %v", created, err)
	}

	// The old bot's record transaction: bridge lock held, wait written,
	// not yet committed.
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE chat_bridges SET approval_cooldown_until=NOW()+INTERVAL '10 minutes' WHERE kind=$1`, kind); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE chat_bridge_approvals SET send_retry_at=NOW()+INTERVAL '10 minutes' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, Config: []byte(`{"bot_token":"B"}`), AllowedChats: []string{"100"}}, true)
		done <- err
	}()
	select {
	case err := <-done:
		_ = tx.Rollback()
		t.Fatalf("replacement save completed (err %v) while the record was uncommitted", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var rowWait bool
	if err := d.QueryRow(`SELECT send_retry_at IS NOT NULL FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&rowWait); err != nil || rowWait {
		t.Fatalf("row wait committed under the lock = %v %v, want cleared by the replacement save", rowWait, err)
	}
}

// TestChatBridgeConfigIdentityIgnoresUnusedFields covers the identity
// scope: fields the transport never reads do not change the identity, so
// a settings save that only adds such a field cannot clear a committed
// cooldown, while the credential and the destination still do.
func TestChatBridgeConfigIdentityIgnoresUnusedFields(t *testing.T) {
	base, err := ChatBridgeConfigIdentity("telegram", []byte(`{"bot_token":"A","base_url":"https://api.telegram.org"}`))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := ChatBridgeConfigIdentity("telegram", []byte(`{"bot_token":"A","base_url":"https://api.telegram.org","note":"hello","retry":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if extra != base {
		t.Fatal("identity changed by fields Telegram never reads")
	}
	otherToken, err := ChatBridgeConfigIdentity("telegram", []byte(`{"bot_token":"B","base_url":"https://api.telegram.org"}`))
	if err != nil {
		t.Fatal(err)
	}
	if otherToken == base {
		t.Fatal("identity did not change with the bot token")
	}
	otherBase, err := ChatBridgeConfigIdentity("telegram", []byte(`{"bot_token":"A","base_url":"https://bot-api.example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	if otherBase == base {
		t.Fatal("identity did not change with the API address")
	}
}
