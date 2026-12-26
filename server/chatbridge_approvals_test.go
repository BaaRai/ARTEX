package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
)

func TestChatBridgeApprovals(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.UpsertTaskCredential(tid, db.TaskCredentialInput{Domain: "app.example", Username: "admin", Password: "Demo-Secret-4242", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	// Chat 100 (private) and group -100 select the task. The group has no
	// allowed user, so nobody there could press: it gets no push.
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"100", "-100"}}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "-100", "supergroup", tid); err != nil {
		t.Fatal(err)
	}
	newPending := func() int64 {
		t.Helper()
		id, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"cat /etc/shadow","password":"Demo-Secret-4242"}`), "rule says ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}

	first := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 || fake.buttons[0].chatID != "100" {
		t.Fatalf("pushes = %+v, want one to chat 100", fake.buttons)
	}
	msg := fake.buttons[0]
	if !strings.Contains(msg.text, "Approval needed · task #"+task.ID) || !strings.Contains(msg.text, "Tool: bash · worker-1") || !strings.Contains(msg.text, "Risk: ") {
		t.Fatalf("push text = %q", msg.text)
	}
	// Excerpts are off: the request and the reason stay in ARTEX.
	if strings.Contains(msg.text, "shadow") || strings.Contains(msg.text, "rule says") || strings.Contains(msg.text, "Demo-Secret") {
		t.Fatalf("push text leaked the request: %q", msg.text)
	}
	if len(msg.rows) != 1 || len(msg.rows[0]) != 2 || msg.rows[0][0].Text != "Allow" || msg.rows[0][1].Text != "Block" {
		t.Fatalf("buttons = %+v", msg.rows)
	}
	allowData, blockData := msg.rows[0][0].Data, msg.rows[0][1].Data
	if len(allowData) > 64 || !strings.HasPrefix(allowData, "ap:") || allowData[:len(allowData)-1] != blockData[:len(blockData)-1] {
		t.Fatalf("callback data = %q / %q", allowData, blockData)
	}
	// The nonce is not stored, only its hash.
	var stored string
	if err := pg.QueryRow(`SELECT nonce_hash FROM chat_bridge_approvals WHERE pending_id=$1`, first).Scan(&stored); err != nil || strings.Contains(allowData, stored) || strings.Contains(stored, strings.Split(allowData, ":")[1]) {
		t.Fatalf("stored nonce = %q, %v", stored, err)
	}
	// The next tick sends nothing new.
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 {
		t.Fatalf("pushed twice: %+v", fake.buttons)
	}

	// Allow, pressed through the poller like a real update.
	press := func(data, chat, messageID string) {
		t.Helper()
		fake.updates = []chatbridge.Update{{ID: time.Now().UnixNano(), ChatID: chat, ChatType: chatbridge.ChatTypePrivate, UserID: "7", UserName: "op", CallbackID: "cb", CallbackData: data, MessageID: messageID}}
		s.chatBridges.step(ctx, fakeBridgeKind)
	}
	press(allowData, "100", msg.messageID)
	if p, _ := pg.GetInterceptPending(first); p == nil || p.Status != "allowed" {
		t.Fatalf("pending after Allow = %+v", p)
	}
	if last := fake.toasts[len(fake.toasts)-1]; !strings.Contains(last, "Allowed by @op") {
		t.Fatalf("toast = %q", last)
	}
	if edit := fake.edits[msg.messageID]; !strings.HasPrefix(edit, msg.text) || !strings.Contains(edit, "Allowed by @op") {
		t.Fatalf("edit = %q", edit)
	}
	// The nonce works once: Block on the same message does nothing.
	press(blockData, "100", msg.messageID)
	if last := fake.toasts[len(fake.toasts)-1]; !strings.Contains(last, "no longer works") {
		t.Fatalf("second press toast = %q", last)
	}
	if p, _ := pg.GetInterceptPending(first); p.Status != "allowed" {
		t.Fatalf("second press changed the decision: %+v", p)
	}

	// A second request: its buttons are bound to their chat and message.
	second := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 2 {
		t.Fatalf("second push = %+v", fake.buttons)
	}
	msg2 := fake.buttons[1]
	reply := s.bridgeApprovalPress(ctx, chatbridge.Request{Kind: fakeBridgeKind, ChatID: "-100", ChatType: "supergroup", UserID: "7", Args: msg2.rows[0][0].Data, MessageID: msg2.messageID})
	if !strings.Contains(reply.Toast, "no longer works") {
		t.Fatalf("press from another chat = %+v", reply)
	}
	reply = s.bridgeApprovalPress(ctx, chatbridge.Request{Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate, UserID: "7", Args: msg2.rows[0][0].Data, MessageID: msg.messageID})
	if !strings.Contains(reply.Toast, "no longer works") {
		t.Fatalf("press on another message = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(second); p.Status != "pending" {
		t.Fatalf("a refused press decided the request: %+v", p)
	}
	// Decided in the web UI: the next tick removes the buttons.
	if err := s.m.interceptor.Decide(second, false, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if edit := fake.edits[msg2.messageID]; !strings.Contains(edit, "Decided in ARTEX: blocked") {
		t.Fatalf("edit after a web decision = %q", edit)
	}
	press(msg2.rows[0][0].Data, "100", msg2.messageID)
	if last := fake.toasts[len(fake.toasts)-1]; !strings.Contains(last, "no longer works") {
		t.Fatalf("press after a web decision = %q", last)
	}

	// With excerpts on, the request is shown, filtered.
	setBridgeShareText(t, s, true)
	newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	text := fake.buttons[len(fake.buttons)-1].text
	if !strings.Contains(text, "Request: ") || !strings.Contains(text, "cat /etc/shadow") || strings.Contains(text, "Demo-Secret-4242") || !strings.Contains(text, "Reason: rule says ask") {
		t.Fatalf("push with excerpts = %q", text)
	}
}

func TestParseApprovalData(t *testing.T) {
	nonce, err := newApprovalNonce()
	if err != nil {
		t.Fatal(err)
	}
	for _, allow := range []bool{true, false} {
		n, a, ok := parseApprovalData(approvalData(nonce, allow))
		if !ok || n != nonce || a != allow {
			t.Fatalf("round trip %v = %q %v %v", allow, n, a, ok)
		}
	}
	for _, bad := range []string{"", "ap", "ap:" + nonce, "ap:" + nonce + ":x", "xx:" + nonce + ":a", "ap:short:a", "ap:" + nonce + ":a:extra"} {
		if _, _, ok := parseApprovalData(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestApprovalReasonExcerptFiltersTargetPromptLines(t *testing.T) {
	push := db.ChatBridgePush{
		TaskID:    "task-42",
		ToolName:  "Bash",
		ToolInput: json.RawMessage(`{"command":"curl 'https://app.example/private/path?opaque=value'"}`),
		TargetKey: "app.example:443",
		Reason: "Title: Review shell command access to app.example:443\n" +
			"Action: Send a request.\n" +
			"Destination: app.example:443.\n" +
			"Flagged value: https://app.example/private/path?opaque=value\n" +
			"Location: request URL.\n" +
			"Reason: Manual review required.\n" +
			"Action: Confirm the maintenance window.\n" +
			"Redirect: A redirect from origin.example leads to this target.\n" +
			"Risk: The request may disclose data.\n" +
			"Permission scope: Target app.example:443 is not approved for task 42.",
	}
	reason := approvalReasonExcerpt(push, nil)
	for _, want := range []string{
		"Reason: Manual review required.",
		"Action: Confirm the maintenance window.",
		"Redirect: A redirect from origin.example leads to this target.",
		"Risk: The request may disclose data.",
		"Permission scope: Target app.example:443 is not approved for task 42.",
	} {
		if !strings.Contains(reason, want) {
			t.Errorf("target reason does not contain %q: %q", want, reason)
		}
	}
	if !strings.HasPrefix(reason, "Reason:") {
		t.Errorf("target reason = %q, want Reason line first", reason)
	}
	if strings.Contains(reason, "private/path?opaque=value") {
		t.Fatalf("target reason contains raw URL components: %q", reason)
	}

	misaligned := push
	misaligned.Reason = "Title: Review shell command access to app.example:443\n" +
		"injected title continuation\n" +
		"Action: Send a request.\n" +
		"Destination: app.example:443.\n" +
		"Flagged value: https://app.example/private/path?opaque=value\n" +
		"Location: request URL.\n" +
		"Reason: Manual review required.\n" +
		"Action: Confirm the maintenance window."
	if got, want := approvalReasonExcerpt(misaligned, nil), "Reason: Manual review required."; got != want {
		t.Fatalf("misaligned structured reason = %q, want %q", got, want)
	}
	misaligned.Reason = "Title: Review shell command access\nmisaligned title continuation"
	if got := approvalReasonExcerpt(misaligned, nil); got != "" {
		t.Fatalf("misaligned structured reason without Reason line = %q, want empty", got)
	}

	ordinary := db.ChatBridgePush{Reason: "ordinary non-target reason"}
	if got := approvalReasonExcerpt(ordinary, nil); got != ordinary.Reason {
		t.Fatalf("non-target reason = %q, want %q", got, ordinary.Reason)
	}

	legacy := db.ChatBridgePush{TargetKey: "legacy.example:443", Reason: "legacy target gate reason without a structured preamble"}
	if got := approvalReasonExcerpt(legacy, nil); got != legacy.Reason {
		t.Fatalf("legacy target reason = %q, want %q", got, legacy.Reason)
	}
}

// TestChatBridgeApprovalRechecksAccess covers the batch-dispatch race: the
// poller authorized the button with the allowlist it loaded, and the sender is
// removed before the queued press is handled. The handler must re-read the
// bridge, refuse the press, and leave the button open for the current members.
func TestChatBridgeApprovalRechecksAccess(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"-100"}, AllowedUsers: []string{"7"},
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "-100", "supergroup", tid); err != nil {
		t.Fatal(err)
	}
	pending, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })

	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 || fake.buttons[0].chatID != "-100" {
		t.Fatalf("pushes = %+v, want one to the group", fake.buttons)
	}
	msg := fake.buttons[0]
	allowData := msg.rows[0][0].Data

	// The member is removed while the update is queued. The stale dispatcher
	// still reaches the handler; the handler must not spend the button.
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"-100"}, AllowedUsers: []string{},
	}, false); err != nil {
		t.Fatal(err)
	}
	reply := s.bridgeApprovalPress(ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: "-100", ChatType: "supergroup", UserID: "7",
		Args: allowData, MessageID: msg.messageID,
	})
	if !strings.Contains(reply.Toast, "no longer works") {
		t.Fatalf("removed member press = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(pending); p == nil || p.Status != "pending" {
		t.Fatalf("removed member decided the request: %+v", p)
	}
	var open bool
	if err := pg.QueryRow(`SELECT closed_at IS NULL FROM chat_bridge_approvals WHERE pending_id=$1`, pending).Scan(&open); err != nil || !open {
		t.Fatalf("button after removed member press: open=%v err=%v", open, err)
	}

	// A current member can still use the same button.
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"-100"}, AllowedUsers: []string{"7"},
	}, false); err != nil {
		t.Fatal(err)
	}
	reply = s.bridgeApprovalPress(ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: "-100", ChatType: "supergroup", UserID: "7",
		Args: allowData, MessageID: msg.messageID,
	})
	if !strings.Contains(reply.Toast, "Allowed") {
		t.Fatalf("current member press = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(pending); p == nil || p.Status != "allowed" {
		t.Fatalf("current member did not decide: %+v", p)
	}
}

// TestApprovalRateLimitCooldown covers the bridge-wide not-before deadline:
// it is per bridge configuration, keeps the later wait, ignores a
// non-positive wait, and stops blocking once it has passed. A replaced bot
// token is a different configuration, so the old bot's deadline does not
// hold back the replacement bot.
func TestApprovalRateLimitCooldown(t *testing.T) {
	s := &Server{}
	key := approvalCooldownKey("telegram", map[string]any{"bot_token": "old"})
	replaced := approvalCooldownKey("telegram", map[string]any{"bot_token": "new"})
	if key == replaced {
		t.Fatal("cooldown key does not distinguish bot configurations")
	}
	if s.approvalSendCoolingDown(key) {
		t.Fatal("cooling down before any rate limit")
	}
	s.noteApprovalRateLimit(key, 0)
	if s.approvalSendCoolingDown(key) {
		t.Fatal("zero wait started a cooldown")
	}
	s.noteApprovalRateLimit(key, time.Hour)
	if !s.approvalSendCoolingDown(key) {
		t.Fatal("rate limit did not start a cooldown")
	}
	if s.approvalSendCoolingDown(replaced) {
		t.Fatal("cooldown leaked to the replacement bot")
	}
	if s.approvalSendCoolingDown(approvalCooldownKey("other", map[string]any{"bot_token": "old"})) {
		t.Fatal("cooldown leaked to another bridge kind")
	}
	// A shorter later wait does not shorten the deadline.
	s.noteApprovalRateLimit(key, time.Minute)
	if until := s.approvalCooldown[key]; time.Until(until) < 30*time.Minute {
		t.Fatalf("deadline shortened to %v", until)
	}
	// Once the deadline passes, pushes claim again and the entry is dropped.
	s.approvalCooldown[key] = time.Now().Add(-time.Second)
	if s.approvalSendCoolingDown(key) {
		t.Fatal("expired cooldown still blocks")
	}
	if _, ok := s.approvalCooldown[key]; ok {
		t.Fatal("expired cooldown entry kept")
	}
}

// TestCloseSendFailedApprovalRetries covers the failure-close retry: a
// transient error is retried once with the same call (so the recorded
// retry_after wait survives), a second error is reported, and a clean
// false (someone else closed first) is not retried.
func TestCloseSendFailedApprovalRetries(t *testing.T) {
	boom := errors.New("boom")

	calls := 0
	closed, err := closeSendFailedApproval(func() (bool, error) {
		calls++
		if calls == 1 {
			return false, boom
		}
		return true, nil
	})
	if err != nil || !closed || calls != 2 {
		t.Fatalf("transient failure = closed %v err %v calls %d, want true nil 2", closed, err, calls)
	}

	calls = 0
	closed, err = closeSendFailedApproval(func() (bool, error) {
		calls++
		return false, boom
	})
	if !errors.Is(err, boom) || closed || calls != 2 {
		t.Fatalf("persistent failure = closed %v err %v calls %d, want false boom 2", closed, err, calls)
	}

	calls = 0
	closed, err = closeSendFailedApproval(func() (bool, error) {
		calls++
		return false, nil
	})
	if err != nil || closed || calls != 1 {
		t.Fatalf("already closed = closed %v err %v calls %d, want false nil 1", closed, err, calls)
	}
}

// TestChatBridgeApprovalRateLimitAcrossTicks covers a bridge-wide rate
// limit: the refused row records the requested wait, the rest of the batch
// is not claimed, and later ticks claim nothing until the wait passes, so
// no other row burns an attempt during the limit. After the deadline the
// next request is pushed and the refused row still waits out its own
// retry_after.
func TestChatBridgeApprovalRateLimitAcrossTicks(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"100"}}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	newPending := func() int64 {
		t.Helper()
		id, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	first, second := newPending(), newPending()
	rows := func() int {
		t.Helper()
		var n int
		if err := pg.QueryRow(`SELECT count(*) FROM chat_bridge_approvals WHERE kind=$1 AND pending_id IN ($2,$3)`, fakeBridgeKind, first, second).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	fake.buttonsErr = &chatbridge.RetryAfterError{After: time.Hour, Msg: "rate limited"}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if rows() != 1 || len(fake.buttons) != 0 {
		t.Fatalf("after rate-limited tick: rows %d buttons %d, want 1 and 0", rows(), len(fake.buttons))
	}
	var closedBy string
	var waitKept bool
	// The fake asked for an hour; the recorded wait is clamped to the
	// 30-minute button lifetime, so check a bounded range below the clamp
	// rather than a deadline past it.
	if err := pg.QueryRow(`SELECT closed_by, send_retry_at > NOW() + INTERVAL '29 minutes' AND send_retry_at <= NOW() + INTERVAL '30 minutes' FROM chat_bridge_approvals WHERE kind=$1 AND pending_id=$2`, fakeBridgeKind, first).Scan(&closedBy, &waitKept); err != nil {
		t.Fatal(err)
	}
	if closedBy != "send-failed" || !waitKept {
		t.Fatalf("refused row: closed_by %q wait kept %v", closedBy, waitKept)
	}

	// The service recovers, but the wait it asked for has not passed: the
	// next tick still claims nothing.
	fake.buttonsErr = nil
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if rows() != 1 || len(fake.buttons) != 0 {
		t.Fatalf("tick during cooldown: rows %d buttons %d, want 1 and 0", rows(), len(fake.buttons))
	}

	// A replacement server with no in-memory deadline still recovers the
	// recorded wait from the database and claims nothing.
	fresh := &Server{m: s.m, chatBridges: s.chatBridges}
	fresh.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if rows() != 1 || len(fake.buttons) != 0 {
		t.Fatalf("replacement server tick during recorded wait: rows %d buttons %d, want 1 and 0", rows(), len(fake.buttons))
	}

	// Once the deadline passes, the second request is pushed. The refused
	// row is not re-pushed early: its retry backoff still applies.
	if _, err := pg.Exec(`UPDATE chat_bridge_approvals SET send_retry_at=NULL WHERE kind=$1`, fakeBridgeKind); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE chat_bridges SET approval_cooldown_until=NULL WHERE kind=$1`, fakeBridgeKind); err != nil {
		t.Fatal(err)
	}
	s.approvalCooldownMu.Lock()
	for k := range s.approvalCooldown {
		s.approvalCooldown[k] = time.Now().Add(-time.Second)
	}
	s.approvalCooldownMu.Unlock()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if rows() != 2 || len(fake.buttons) != 1 {
		t.Fatalf("tick after cooldown: rows %d buttons %d, want 2 and 1", rows(), len(fake.buttons))
	}
	var attempts int
	if err := pg.QueryRow(`SELECT send_attempts FROM chat_bridge_approvals WHERE kind=$1 AND pending_id=$2`, fakeBridgeKind, first).Scan(&attempts); err != nil || attempts != 1 {
		t.Fatalf("refused row attempts = %d %v, want 1", attempts, err)
	}
}
