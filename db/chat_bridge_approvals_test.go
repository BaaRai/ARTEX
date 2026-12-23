package db

import (
	"context"
	"strconv"
	"testing"
	"time"
)

func TestChatBridgeApprovalLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approvals"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge approvals", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskID := strconv.FormatInt(task.ID, 10)
	pending, err := d.CreateInterceptPending(0, 0, taskID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })

	// Nothing to push until a chat selects the task.
	if got, err := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "", false, 10); err != nil || len(got) != 0 {
		t.Fatalf("before selection: %+v %v", got, err)
	}
	if err := d.SetChatBridgeTask(ctx, kind, "100", "private", task.ID); err != nil {
		t.Fatal(err)
	}
	// A group that selected the same task is pushed to only when groups can
	// act (some user is allowed), and no chat outside the allowlist is.
	if err := d.SetChatBridgeTask(ctx, kind, "-100", "supergroup", task.ID); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		chats  []string
		groups bool
		want   int
	}{{[]string{"100", "-100"}, true, 2}, {[]string{"100", "-100"}, false, 1}, {[]string{"-100"}, false, 0}, {nil, true, 0}} {
		if got, err := d.ChatBridgeApprovalsToPush(ctx, kind, c.chats, c.groups, "", false, 10); err != nil || len(got) != c.want {
			t.Fatalf("to push for %v groups=%v = %+v %v, want %d", c.chats, c.groups, got, err, c.want)
		}
	}
	got, err := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "", false, 10)
	if err != nil || len(got) != 1 || got[0].PendingID != pending || got[0].ChatID != "100" || got[0].ChatType != "private" || got[0].ToolName != "bash" {
		t.Fatalf("to push = %+v %v", got, err)
	}

	id, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-1", "Approval needed", "", time.Now().Add(time.Hour))
	if err != nil || !created {
		t.Fatalf("create = %v %v", created, err)
	}
	// The same request is pushed to the same chat once.
	if _, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "hash-2", "again", "", time.Now().Add(time.Hour)); err != nil || created {
		t.Fatalf("second create = %v %v", created, err)
	}
	if got, _ := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "", false, 10); len(got) != 0 {
		t.Fatalf("still to push after create: %+v", got)
	}
	// Before the message id is known, a press cannot count.
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "", "hash-1", "u", br.ConfigVersion, "", false); err != nil || a != nil {
		t.Fatalf("press before send = %+v %v", a, err)
	}
	if err := d.SetChatBridgeApprovalMessage(ctx, id, "555"); err != nil {
		t.Fatal(err)
	}

	// A press from another chat, on another message or with another nonce
	// does not count.
	for _, c := range []struct{ chat, msg, hash string }{{"200", "555", "hash-1"}, {"100", "556", "hash-1"}, {"100", "555", "hash-x"}} {
		if a, err := d.UseChatBridgeApproval(ctx, kind, c.chat, c.msg, c.hash, "u", br.ConfigVersion, "", false); err != nil || a != nil {
			t.Fatalf("press %+v = %+v %v", c, a, err)
		}
	}
	// The right press counts once.
	a, err := d.UseChatBridgeApproval(ctx, kind, "100", "555", "hash-1", "telegram user 7", br.ConfigVersion, "", false)
	if err != nil || a == nil || a.PendingID != pending || a.MessageText != "Approval needed" {
		t.Fatalf("press = %+v %v", a, err)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "555", "hash-1", "telegram user 7", br.ConfigVersion, "", false); err != nil || a != nil {
		t.Fatalf("second press = %+v %v", a, err)
	}
	// A used push is not closed again.
	if ok, err := d.CloseChatBridgeApproval(ctx, id, "expired"); err != nil || ok {
		t.Fatalf("close after use = %v %v", ok, err)
	}
}

func TestChatBridgeApprovalRepushAfterConnectionChange(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approval-repush"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	if _, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100"}}, false); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge approval repush", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetChatBridgeTask(ctx, kind, "100", "private", task.ID); err != nil {
		t.Fatal(err)
	}
	newPending := func() int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, strconv.FormatInt(task.ID, 10), "worker-1", "bash", []byte(`{}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	push := func(pending int64, hash, connection string) int64 {
		t.Helper()
		id, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, hash, "text", connection, time.Now().Add(time.Hour))
		if err != nil || !created {
			t.Fatalf("create %s = id %d created %v err %v", connection, id, created, err)
		}
		if err := d.SetChatBridgeApprovalMessage(ctx, id, "m-"+hash); err != nil {
			t.Fatal(err)
		}
		return id
	}

	pending := newPending()
	oldID := push(pending, "old-hash", "old-connection")
	if ok, err := d.CloseChatBridgeApproval(ctx, oldID, "connection-changed"); err != nil || !ok {
		t.Fatalf("close old connection = %v %v", ok, err)
	}
	// The closed row stays as history, but the replacement connection may
	// push a fresh button for the same still-pending request.
	got, err := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "new-connection", false, 10)
	if err != nil || len(got) != 1 || got[0].PendingID != pending {
		t.Fatalf("to push after connection close = %+v %v", got, err)
	}
	newID := push(pending, "new-hash", "new-connection")
	if newID == oldID {
		t.Fatal("replacement reused the closed approval row")
	}
	var oldClosed bool
	if err := d.QueryRow(`SELECT closed_at IS NOT NULL FROM chat_bridge_approvals WHERE id=$1`, oldID).Scan(&oldClosed); err != nil || !oldClosed {
		t.Fatalf("old approval closed=%v err=%v", oldClosed, err)
	}
	if got, _ := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "new-connection", false, 10); len(got) != 0 {
		t.Fatalf("open replacement did not deduplicate the push: %+v", got)
	}
	// A row closed for another reason remains a tombstone: an expired push
	// must not be sent again to the same connection.
	if ok, err := d.CloseChatBridgeApproval(ctx, newID, "expired"); err != nil || !ok {
		t.Fatalf("close replacement = %v %v", ok, err)
	}
	if got, _ := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "new-connection", false, 10); len(got) != 0 {
		t.Fatalf("expired approval was pushed again: %+v", got)
	}

	// A row that failed on the old connection must not consume the
	// replacement's only push either.
	other := newPending()
	otherID := push(other, "other-old-hash", "old-connection")
	if ok, err := d.CloseChatBridgeApproval(ctx, otherID, "send-failed"); err != nil || !ok {
		t.Fatalf("close old send failure = %v %v", ok, err)
	}
	got, err = d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "new-connection", false, 10)
	if err != nil || len(got) != 1 || got[0].PendingID != other {
		t.Fatalf("old connection send failure blocked the replacement: %+v %v", got, err)
	}
}

func TestChatBridgeApprovalRetryAfterSendFailure(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approval-retry"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	if _, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100"}}, false); err != nil {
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
	newPending := func() int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, strconv.FormatInt(task.ID, 10), "worker-1", "bash", []byte(`{}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}

	pending := newPending()
	expires := time.Now().Add(time.Hour)
	id, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, "old-hash", "old text", "conn", expires)
	if err != nil || !created {
		t.Fatalf("create = id %d created %v err %v", id, created, err)
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, id, "send-failed"); err != nil || !ok {
		t.Fatalf("close failed send = %v %v", ok, err)
	}
	// The transport confirmed non-delivery, so the same connection may retry it.
	got, err := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "conn", false, 10)
	if err != nil || len(got) != 1 || got[0].PendingID != pending {
		t.Fatalf("to push after failed send = %+v %v", got, err)
	}
	retryExpires := expires.Add(time.Hour)
	retryID, retried, err := d.RetryChatBridgeApproval(ctx, kind, "100", pending, "conn", "new-hash", "new text", false, retryExpires)
	if err != nil || !retried || retryID != id {
		t.Fatalf("retry = id %d retried %v err %v, want id %d", retryID, retried, err, id)
	}
	var nonce, text, messageID string
	var storedExpires time.Time
	var open bool
	if err := d.QueryRow(`SELECT nonce_hash, message_text, message_id, expires_at, closed_at IS NULL FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&nonce, &text, &messageID, &storedExpires, &open); err != nil {
		t.Fatal(err)
	}
	expiresOK := storedExpires.Sub(retryExpires) < time.Millisecond && retryExpires.Sub(storedExpires) < time.Millisecond
	if !open || nonce != "new-hash" || text != "new text" || messageID != "" || !expiresOK {
		t.Fatalf("reopened row: open=%v nonce=%q text=%q message=%q expires=%v", open, nonce, text, messageID, storedExpires)
	}
	if got, _ := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "conn", false, 10); len(got) != 0 {
		t.Fatalf("open retry did not deduplicate: %+v", got)
	}
	// A normal closure remains a tombstone on this connection.
	if ok, err := d.CloseChatBridgeApproval(ctx, id, "expired"); err != nil || !ok {
		t.Fatalf("close retry = %v %v", ok, err)
	}
	if got, _ := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "conn", false, 10); len(got) != 0 {
		t.Fatalf("expired retry was pushed again: %+v", got)
	}

	// A failed row belongs to its connection; a replacement must not reopen
	// it, even though the replacement may create its own push.
	other := newPending()
	otherID, _, err := d.CreateChatBridgeApproval(ctx, kind, "100", other, "other-hash", "other text", "old-conn", expires)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.CloseChatBridgeApproval(ctx, otherID, "send-failed"); err != nil || !ok {
		t.Fatalf("close other connection = %v %v", ok, err)
	}
	if retryID, retried, err := d.RetryChatBridgeApproval(ctx, kind, "100", other, "new-conn", "replacement-hash", "replacement", false, expires); err != nil || retried || retryID != 0 {
		t.Fatalf("cross-connection retry = id %d retried %v err %v", retryID, retried, err)
	}
	got, err = d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "new-conn", false, 10)
	foundOther := false
	for _, p := range got {
		foundOther = foundOther || p.PendingID == other
	}
	if err != nil || !foundOther {
		t.Fatalf("replacement push after failed old connection = %+v %v", got, err)
	}
}

func TestChatBridgeApprovalRetryScheduling(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approval-schedule"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	if _, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100", "200"}}, false); err != nil {
		t.Fatal(err)
	}
	taskA, err := d.CreateTask("chat bridge retry schedule A", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskA.ID) })
	taskB, err := d.CreateTask("chat bridge retry schedule B", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskB.ID) })
	if err := d.SetChatBridgeTask(ctx, kind, "100", "private", taskA.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetChatBridgeTask(ctx, kind, "200", "private", taskB.ID); err != nil {
		t.Fatal(err)
	}
	newPending := func(taskID string) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, taskID, "worker-1", "bash", []byte(`{}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}

	// Twenty-five old requests on chat 100 have a retryable failed push.
	var pending []int64
	for i := 0; i < 25; i++ {
		id := newPending(strconv.FormatInt(taskA.ID, 10))
		pending = append(pending, id)
		rowID, created, err := d.CreateChatBridgeApproval(ctx, kind, "100", id, "old-"+strconv.FormatInt(id, 10), "text", "conn", time.Now().Add(time.Hour))
		if err != nil || !created {
			t.Fatalf("create failed push %d = %v %v", id, created, err)
		}
		if ok, err := d.CloseChatBridgeApproval(ctx, rowID, "send-failed"); err != nil || !ok {
			t.Fatalf("close failed push %d = %v %v", id, ok, err)
		}
	}
	// A healthy chat has new work that must not sit behind all 25 retries.
	healthy := newPending(strconv.FormatInt(taskB.ID, 10))
	got, err := d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100", "200"}, false, "conn", false, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundHealthy := false
	for _, p := range got {
		foundHealthy = foundHealthy || p.PendingID == healthy
	}
	if !foundHealthy {
		t.Fatalf("new healthy-chat work was starved by retries: %+v", got)
	}

	// Retry the first full batch, then verify the next batch rotates in work
	// that has not had an attempt yet instead of selecting the same rows.
	got, err = d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "conn", false, 20)
	if err != nil || len(got) != 20 {
		t.Fatalf("first retry batch = %d, %v; want 20", len(got), err)
	}
	first := map[int64]bool{}
	for _, p := range got {
		first[p.PendingID] = true
		retryID, retried, err := d.RetryChatBridgeApproval(ctx, kind, "100", p.PendingID, "conn", "retry-"+strconv.FormatInt(p.PendingID, 10), "retry", false, time.Now().Add(2*time.Hour))
		if err != nil || !retried {
			t.Fatalf("retry %d = %v %v", p.PendingID, retried, err)
		}
		// The send fails again, making the row eligible for the next round.
		if ok, err := d.CloseChatBridgeApproval(ctx, retryID, "send-failed"); err != nil || !ok {
			t.Fatalf("close retry %d = %v %v", p.PendingID, ok, err)
		}
	}
	got, err = d.ChatBridgeApprovalsToPush(ctx, kind, []string{"100"}, false, "conn", false, 20)
	if err != nil || len(got) != 20 {
		t.Fatalf("second retry batch = %d, %v; want 20", len(got), err)
	}
	rotatedIn, rotatedOut := false, false
	for _, p := range got {
		if !first[p.PendingID] {
			rotatedIn = true
		}
	}
	for id := range first {
		found := false
		for _, p := range got {
			found = found || p.PendingID == id
		}
		rotatedOut = rotatedOut || !found
	}
	if !rotatedIn || !rotatedOut {
		t.Fatalf("retry batch did not rotate: rotatedIn=%v rotatedOut=%v", rotatedIn, rotatedOut)
	}
}

func TestChatBridgeApprovalsToClose(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approvals-close"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	newPending := func() int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, "", "worker-1", "bash", []byte(`{}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	open, decided, expired := newPending(), newPending(), newPending()
	push := func(pending int64, hash string, expires time.Time) int64 {
		t.Helper()
		id, _, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, hash, "text", "", expires)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetChatBridgeApprovalMessage(ctx, id, "m"+hash); err != nil {
			t.Fatal(err)
		}
		return id
	}
	push(open, "h-open", time.Now().Add(time.Hour))
	decidedRow := push(decided, "h-decided", time.Now().Add(time.Hour))
	expiredRow := push(expired, "h-expired", time.Now().Add(-time.Minute))
	if err := d.DecideInterceptPending(decided, "allowed"); err != nil {
		t.Fatal(err)
	}

	got, err := d.ChatBridgeApprovalsToClose(ctx, kind, "", true, 10)
	if err != nil || len(got) != 2 || got[0].ID != decidedRow || got[0].PendingStatus != "allowed" || got[1].ID != expiredRow || got[1].PendingStatus != "pending" {
		t.Fatalf("to close = %+v %v", got, err)
	}
	// An expired nonce no longer counts.
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "mh-expired", "h-expired", "u", br.ConfigVersion, "", false); err != nil || a != nil {
		t.Fatalf("expired press = %+v %v", a, err)
	}
	for _, a := range got {
		if ok, err := d.CloseChatBridgeApproval(ctx, a.ID, "decided"); err != nil || !ok {
			t.Fatalf("close %d = %v %v", a.ID, ok, err)
		}
	}
	if got, _ := d.ChatBridgeApprovalsToClose(ctx, kind, "", true, 10); len(got) != 0 {
		t.Fatalf("after close: %+v", got)
	}
}

func TestChatBridgeApprovalConnection(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approval-connection"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	newPending := func() int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, "", "worker-1", "bash", []byte(`{}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	push := func(pending int64, hash, connection string) int64 {
		t.Helper()
		id, _, err := d.CreateChatBridgeApproval(ctx, kind, "100", pending, hash, "text", connection, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetChatBridgeApprovalMessage(ctx, id, "m-"+hash); err != nil {
			t.Fatal(err)
		}
		return id
	}

	oldPending := newPending()
	oldID := push(oldPending, "old", "old-connection")
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-old", "old", "u", br.ConfigVersion, "new-connection", false); err != nil || a != nil {
		t.Fatalf("press through a replacement connection = %+v %v", a, err)
	}
	var open bool
	if err := d.QueryRow(`SELECT closed_at IS NULL FROM chat_bridge_approvals WHERE id=$1`, oldID).Scan(&open); err != nil || !open {
		t.Fatalf("mismatched press closed the row: open=%v err=%v", open, err)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-old", "old", "u", br.ConfigVersion, "old-connection", false); err != nil || a == nil {
		t.Fatalf("press on the original connection = %+v %v", a, err)
	}

	legacyPending := newPending()
	legacyID := push(legacyPending, "legacy", "")
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-legacy", "legacy", "u", br.ConfigVersion, "current", false); err != nil || a != nil {
		t.Fatalf("legacy row without the legacy allowance = %+v %v", a, err)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "100", "m-legacy", "legacy", "u", br.ConfigVersion, "current", true); err != nil || a == nil {
		t.Fatalf("legacy row with the legacy allowance = %+v %v", a, err)
	}
	_ = legacyID

	mismatchPending := newPending()
	mismatchID := push(mismatchPending, "mismatch", "old-connection")
	currentPending := newPending()
	push(currentPending, "current", "current-connection")
	rows, err := d.ChatBridgeApprovalsToClose(ctx, kind, "current-connection", false, 10)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, a := range rows {
		found = found || a.ID == mismatchID
		if a.ID == mismatchID && a.Connection != "old-connection" {
			t.Fatalf("mismatched row connection = %q", a.Connection)
		}
	}
	if !found {
		t.Fatal("a replaced connection was not selected for closure")
	}

	// Non-Telegram rows without a connection predate connection tracking and
	// cannot be proven to belong to the current destination. They must be
	// selected even while otherwise live, unless legacy rows are allowed.
	unboundPending := newPending()
	unboundID := push(unboundPending, "unbound", "")
	rows, err = d.ChatBridgeApprovalsToClose(ctx, kind, "current-connection", false, 10)
	if err != nil {
		t.Fatal(err)
	}
	found = false
	for _, a := range rows {
		found = found || a.ID == unboundID
	}
	if !found {
		t.Fatal("an unbound non-Telegram approval was not selected for closure")
	}
	rows, err = d.ChatBridgeApprovalsToClose(ctx, kind, "current-connection", true, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range rows {
		if a.ID == unboundID {
			t.Fatal("an allowed legacy approval was selected for closure")
		}
	}
}

// TestChatBridgeApprovalStaleConfig verifies that a button press is refused
// after the bridge configuration changed, and counts only with the current
// config version. This is the batch-dispatch race: the poller authorized the
// update with an older allowlist.
func TestChatBridgeApprovalStaleConfig(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const kind = "t-bridge-approval-stale"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"-100"}, AllowedUsers: []string{"7"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := d.CreateInterceptPending(0, 0, "", "worker-1", "bash", []byte(`{}`), "ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })
	id, created, err := d.CreateChatBridgeApproval(ctx, kind, "-100", pending, "hash-stale", "text", "", time.Now().Add(time.Hour))
	if err != nil || !created {
		t.Fatalf("create = %v %v", created, err)
	}
	if err := d.SetChatBridgeApprovalMessage(ctx, id, "m-stale"); err != nil {
		t.Fatal(err)
	}
	next, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"-100"}, AllowedUsers: []string{}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if next.ConfigVersion == br.ConfigVersion {
		t.Fatalf("config version did not change: %d", next.ConfigVersion)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "-100", "m-stale", "hash-stale", "7", br.ConfigVersion, "", false); err != nil || a != nil {
		t.Fatalf("stale press = %+v %v", a, err)
	}
	var open bool
	if err := d.QueryRow(`SELECT closed_at IS NULL FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&open); err != nil || !open {
		t.Fatalf("button after stale press: open=%v err=%v", open, err)
	}
	if a, err := d.UseChatBridgeApproval(ctx, kind, "-100", "m-stale", "hash-stale", "7", next.ConfigVersion, "", false); err != nil || a == nil {
		t.Fatalf("current press = %+v %v", a, err)
	}
}
