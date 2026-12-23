package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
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

func setupTargetApprovalTest(t *testing.T) (*Server, *Task, *fakeBridgeTransport, *db.DB, int64) {
	t.Helper()
	s, task, fake := bridgeCommandServer(t)
	s.sandboxMode = sandbox.ModeRequired
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.Exec(`UPDATE tasks SET target_gate=true WHERE id=$1`, tid); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"100"},
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	return s, task, fake, pg, tid
}

func cleanupTargetApproval(t *testing.T, pg *db.DB, tid, pending int64) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM chat_bridge_approvals WHERE pending_id=$1`, pending)
		_, _ = pg.Exec(`DELETE FROM target_pins WHERE task_id=$1`, tid)
		_, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending)
	})
}

func TestChatBridgeTargetAllowGrantsEgressWithApproval(t *testing.T) {
	s, task, fake, pg, tid := setupTargetApprovalTest(t)
	ctx := context.Background()
	pending := openTargetRow(t, pg, taskRef(t, task), "app.example.com", "203.0.113.7")
	cleanupTargetApproval(t, pg, tid, pending)

	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 {
		t.Fatalf("pushes = %d, want the target approval", len(fake.buttons))
	}
	msg := fake.buttons[0]
	if len(msg.rows) != 1 || len(msg.rows[0]) != 3 || msg.rows[0][0].Text != "Allow" || msg.rows[0][1].Text != "Allow + egress" || msg.rows[0][2].Text != "Block" {
		t.Fatalf("buttons = %+v, want Allow, Allow + egress and Block", msg.rows)
	}
	if !strings.Contains(msg.text, "Egress grant: app.example.com: 203.0.113.7") || !strings.Contains(msg.text, "Allow + egress also adds the exact host and the addresses shown") || !strings.Contains(msg.text, "not limited to the pin's port") {
		t.Fatalf("target approval does not preview the egress grant: %q", msg.text)
	}
	reply := s.bridgeApprovalPress(ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate,
		UserID: "7", UserName: "op", Args: msg.rows[0][1].Data, MessageID: msg.messageID,
	})
	if !strings.Contains(reply.Toast, "Allowed with egress by @op") {
		t.Fatalf("press reply = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(pending); p == nil || p.Status != "allowed" {
		t.Fatalf("pending after chat Allow + egress = %+v", p)
	}
	info := taskSandboxRunInfo(pg, t.TempDir(), task.ID)
	if !scopeHas(info.ScopeDomains, "=app.example.com") || !scopeHas(info.ScopeCIDRs, "203.0.113.7/32") {
		t.Fatalf("runner scope = domains %v cidrs %v, want the target and its displayed address", info.ScopeDomains, info.ScopeCIDRs)
	}
}

func TestChatBridgeTargetAllowWithoutEgressLeavesScopeEmpty(t *testing.T) {
	s, task, fake, pg, tid := setupTargetApprovalTest(t)
	ctx := context.Background()
	pending := openTargetRow(t, pg, taskRef(t, task), "gate-only.example.com", "203.0.113.8")
	cleanupTargetApproval(t, pg, tid, pending)

	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 || len(fake.buttons[0].rows[0]) != 3 {
		t.Fatalf("target push = %+v, want Allow, Allow + egress and Block", fake.buttons)
	}
	msg := fake.buttons[0]
	reply := s.bridgeApprovalPress(ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate,
		UserID: "7", UserName: "op", Args: msg.rows[0][0].Data, MessageID: msg.messageID,
	})
	if !strings.Contains(reply.Toast, "Allowed by @op") || strings.Contains(reply.Toast, "egress") {
		t.Fatalf("gate-only press reply = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(pending); p == nil || p.Status != "allowed" {
		t.Fatalf("pending after gate-only Allow = %+v", p)
	}
	info := taskSandboxRunInfo(pg, t.TempDir(), task.ID)
	if scopeHas(info.ScopeDomains, "=gate-only.example.com") || scopeHas(info.ScopeCIDRs, "203.0.113.8/32") {
		t.Fatalf("gate-only Allow wrote runner scope: domains %v cidrs %v", info.ScopeDomains, info.ScopeCIDRs)
	}
}

func TestChatBridgeTargetEgressFailureRestoresButton(t *testing.T) {
	s, task, fake, pg, tid := setupTargetApprovalTest(t)
	ctx := context.Background()
	pending := openTargetRow(t, pg, taskRef(t, task), "retry.example.com", "203.0.113.9")
	cleanupTargetApproval(t, pg, tid, pending)

	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 {
		t.Fatalf("pushes = %d, want the target approval", len(fake.buttons))
	}
	msg := fake.buttons[0]
	press := func() chatbridge.CallbackReply {
		return s.bridgeApprovalPress(ctx, chatbridge.Request{
			Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate,
			UserID: "7", UserName: "op", Args: msg.rows[0][1].Data, MessageID: msg.messageID,
		})
	}

	assets := s.m.assets
	s.m.assets = nil
	reply := press()
	s.m.assets = assets
	if !strings.Contains(reply.Toast, "egress access was not saved") || !strings.Contains(reply.Toast, "press Allow without egress") || reply.Edit != "" {
		t.Fatalf("failed grant reply = %+v, want a toast that keeps the buttons", reply)
	}
	if p, _ := pg.GetInterceptPending(pending); p == nil || p.Status != "pending" {
		t.Fatalf("failed grant changed the pending request: %+v", p)
	}
	var open bool
	if err := pg.QueryRow(`SELECT closed_at IS NULL FROM chat_bridge_approvals WHERE pending_id=$1`, pending).Scan(&open); err != nil || !open {
		t.Fatalf("approval row after failed grant: open=%v err=%v", open, err)
	}
	if _, edited := fake.edits[msg.messageID]; edited {
		t.Fatal("failed grant edited the message and removed its buttons")
	}

	// The restored row accepts the same nonce again, and the explicit grant
	// commits with its previewed host and address.
	reply = press()
	if !strings.Contains(reply.Toast, "Allowed with egress by @op") {
		t.Fatalf("retry reply = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(pending); p == nil || p.Status != "allowed" {
		t.Fatalf("pending after retry = %+v", p)
	}
	info := taskSandboxRunInfo(pg, t.TempDir(), task.ID)
	if !scopeHas(info.ScopeDomains, "=retry.example.com") || !scopeHas(info.ScopeCIDRs, "203.0.113.9/32") {
		t.Fatalf("runner scope = domains %v cidrs %v, want the retried target", info.ScopeDomains, info.ScopeCIDRs)
	}
}

func TestChatBridgeSandboxModeChangeRepushesTargetPrompt(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	s.sandboxMode = sandbox.ModeOff
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.Exec(`UPDATE tasks SET target_gate=true WHERE id=$1`, tid); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"100"},
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	pending := openTargetRow(t, pg, taskRef(t, task), "mode.example.com", "203.0.113.10")
	cleanupTargetApproval(t, pg, tid, pending)

	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 || len(fake.buttons[0].rows[0]) != 2 || strings.Contains(fake.buttons[0].text, "Egress grant:") {
		t.Fatalf("off-mode target push = %+v, want only Allow and Block", fake.buttons)
	}
	old := fake.buttons[0]

	// A restart into required mode must not let the gate-only prompt stand
	// in for the current disclosure. It is closed and replaced by a fresh
	// prompt with the explicit egress choice.
	s.sandboxMode = sandbox.ModeRequired
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 2 || len(fake.buttons[1].rows[0]) != 3 || !strings.Contains(fake.buttons[1].text, "Egress grant: mode.example.com: 203.0.113.10") {
		t.Fatalf("required-mode repush = %+v", fake.buttons)
	}
	if _, edited := fake.edits[old.messageID]; edited {
		t.Fatal("mode change sent the old approval text to the current connection")
	}
	reply := s.bridgeApprovalPress(ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate,
		UserID: "7", UserName: "op", Args: old.rows[0][0].Data, MessageID: old.messageID,
	})
	if !strings.Contains(reply.Toast, "no longer works") {
		t.Fatalf("old-mode press = %+v, want refusal", reply)
	}
	if p, _ := pg.GetInterceptPending(pending); p == nil || p.Status != "pending" {
		t.Fatalf("old-mode press changed the request: %+v", p)
	}
	fresh := fake.buttons[1]
	reply = s.bridgeApprovalPress(ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate,
		UserID: "7", UserName: "op", Args: fresh.rows[0][1].Data, MessageID: fresh.messageID,
	})
	if !strings.Contains(reply.Toast, "Allowed with egress by @op") {
		t.Fatalf("fresh required-mode press = %+v", reply)
	}
}

func TestChatBridgeApprovalConnectionBindsSandboxMode(t *testing.T) {
	tr := &fakeBridgeTransport{}
	cfg := map[string]any{"bot_token": "x"}
	if chatBridgeApprovalConnection(tr, cfg, sandbox.ModeOff) == chatBridgeApprovalConnection(tr, cfg, sandbox.ModeRequired) {
		t.Fatal("sandbox modes share an approval connection fingerprint")
	}
	if !(&Server{sandboxMode: sandbox.ModeOff}).chatBridgeAllowLegacy(chatbridge.KindTelegram) || (&Server{sandboxMode: sandbox.ModeRequired}).chatBridgeAllowLegacy(chatbridge.KindTelegram) {
		t.Fatal("legacy Telegram rows must be accepted only outside required-sandbox mode")
	}
}

func TestParseApprovalData(t *testing.T) {
	nonce, err := newApprovalNonce()
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{approvalActionAllow, approvalActionAllowEgress, approvalActionBlock} {
		n, a, ok := parseApprovalData(approvalData(nonce, action))
		if !ok || n != nonce || a != action {
			t.Fatalf("round trip %q = %q %q %v", action, n, a, ok)
		}
	}
	for _, bad := range []string{"", "ap", "ap:" + nonce, "ap:" + nonce + ":x", "xx:" + nonce + ":a", "ap:short:a", "ap:" + nonce + ":a:extra"} {
		if _, _, ok := parseApprovalData(bad); ok {
			t.Errorf("%q parsed", bad)
		}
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

// TestChatBridgeApprovalLoopsAreIndependent checks that one bridge's slow
// delivery cannot delay another bridge's approval ticks, and that cancelling
// the context still waits for a tick already in flight.
func TestChatBridgeApprovalCleanupAfterConnectionChange(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	oldCfg := json.RawMessage(`{"bot_token":"x","base_url":"https://old.example"}`)
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true, Config: oldCfg, AllowedChats: []string{"100"},
	}, false); err != nil {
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

	// A push decided under the same connection is edited normally.
	first := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 {
		t.Fatalf("pushes = %d, want 1", len(fake.buttons))
	}
	firstMsg := fake.buttons[0]
	if err := s.m.interceptor.Decide(first, false, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if fake.edits[firstMsg.messageID] == "" {
		t.Fatal("same-connection cleanup did not edit the approval")
	}

	// A push left open across a bot/API replacement is closed in the database
	// but its stored text is not sent to the new destination.
	second := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 2 {
		t.Fatalf("pushes = %d, want 2", len(fake.buttons))
	}
	secondMsg := fake.buttons[1]
	if err := s.m.interceptor.Decide(second, false, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x","base_url":"https://new.example"}`),
		AllowedChats: []string{"100"},
	}, false); err != nil {
		t.Fatal(err)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if _, edited := fake.edits[secondMsg.messageID]; edited {
		t.Fatal("cleanup sent the old approval text to the replacement connection")
	}
	var closed bool
	if err := pg.QueryRow(`SELECT closed_at IS NOT NULL FROM chat_bridge_approvals WHERE pending_id=$1`, second).Scan(&closed); err != nil || !closed {
		t.Fatalf("replaced-connection approval closed=%v err=%v", closed, err)
	}

	// The same protection applies when the chat itself is removed while the
	// connection stays unchanged.
	third := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 3 {
		t.Fatalf("pushes = %d, want 3", len(fake.buttons))
	}
	thirdMsg := fake.buttons[2]
	if err := s.m.interceptor.Decide(third, false, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x","base_url":"https://new.example"}`),
		AllowedChats: nil,
	}, false); err != nil {
		t.Fatal(err)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if _, edited := fake.edits[thirdMsg.messageID]; edited {
		t.Fatal("cleanup sent the old approval text to a chat that is no longer allowed")
	}

	// A press that arrives through the old connection after a replacement
	// must not spend its button under the new configuration.
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x","base_url":"https://new.example"}`),
		AllowedChats: []string{"100"},
	}, false); err != nil {
		t.Fatal(err)
	}
	fourth := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 4 {
		t.Fatalf("pushes = %d, want 4", len(fake.buttons))
	}
	fourthMsg := fake.buttons[3]
	oldConnection := chatBridgeConnection(fake, map[string]any{"bot_token": "x", "base_url": "https://new.example"})
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x","base_url":"https://third.example"}`),
		AllowedChats: []string{"100"},
	}, false); err != nil {
		t.Fatal(err)
	}
	reply := s.bridgeApprovalPress(ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate, UserID: "7",
		Args: fourthMsg.rows[0][0].Data, MessageID: fourthMsg.messageID, Connection: oldConnection,
	})
	if !strings.Contains(reply.Toast, "no longer works") {
		t.Fatalf("press through the old connection = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(fourth); p == nil || p.Status != "pending" {
		t.Fatalf("old-connection press changed the request: %+v", p)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if _, edited := fake.edits[fourthMsg.messageID]; edited {
		t.Fatal("cleanup sent the old approval text to the replacement connection")
	}

	// A non-Telegram row written before connection tracking cannot be proven
	// to belong to the current destination. It is closed even while pending,
	// and its stored text is not sent to the current endpoint.
	unbound := newPending()
	unboundID, _, err := pg.CreateChatBridgeApproval(ctx, fakeBridgeKind, "100", unbound, "unbound-hash", "secret text", "", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeApprovalMessage(ctx, unboundID, "m-unbound"); err != nil {
		t.Fatal(err)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	var unboundClosed bool
	if err := pg.QueryRow(`SELECT closed_at IS NOT NULL FROM chat_bridge_approvals WHERE id=$1`, unboundID).Scan(&unboundClosed); err != nil || !unboundClosed {
		t.Fatalf("unbound approval closed=%v err=%v", unboundClosed, err)
	}
	if _, edited := fake.edits["m-unbound"]; edited {
		t.Fatal("cleanup sent an unbound approval to the current connection")
	}
}

func TestChatBridgeApprovalRetriesFailedSendOnSameConnection(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"100"},
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	pending, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })

	fake.sendButtonErr = &chatbridge.DeliveryError{Err: errors.New("chat unavailable"), Retryable: true}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 0 {
		t.Fatalf("failed send delivered buttons: %+v", fake.buttons)
	}
	var id int64
	var closedBy, messageID, nonceHash string
	if err := pg.QueryRow(`SELECT id, closed_by, message_id, nonce_hash FROM chat_bridge_approvals WHERE pending_id=$1`, pending).Scan(&id, &closedBy, &messageID, &nonceHash); err != nil {
		t.Fatal(err)
	}
	if closedBy != "send-failed" || messageID != "" {
		t.Fatalf("failed send row: closed_by=%q message_id=%q", closedBy, messageID)
	}

	// Restoring the same connection must make the still-pending request
	// deliverable, reusing the failed row rather than adding one per tick.
	fake.sendButtonErr = nil
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 || fake.buttons[0].chatID != "100" {
		t.Fatalf("pushes after recovery = %+v, want one to chat 100", fake.buttons)
	}
	var retryID int64
	var retryNonce, storedMessageID string
	var open bool
	if err := pg.QueryRow(`SELECT id, nonce_hash, message_id, closed_at IS NULL FROM chat_bridge_approvals WHERE pending_id=$1`, pending).Scan(&retryID, &retryNonce, &storedMessageID, &open); err != nil {
		t.Fatal(err)
	}
	if retryID != id || !open || storedMessageID != fake.buttons[0].messageID {
		t.Fatalf("retry row id=%d open=%v message=%q, want reused id=%d with message %q", retryID, open, storedMessageID, id, fake.buttons[0].messageID)
	}
	if retryNonce == nonceHash {
		t.Fatal("retry reused the nonce of the failed send")
	}
	var rows int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM chat_bridge_approvals WHERE pending_id=$1`, pending).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("approval rows = %d, err=%v; want the failed row reused", rows, err)
	}
}

func TestChatBridgeApprovalAmbiguousSendIsNotRetried(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"100"},
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	pending, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })

	// The response was lost after the request reached the chat app. The
	// message may exist, so a second prompt must not be sent.
	fake.sendButtonErr = &chatbridge.DeliveryError{Err: errors.New("response lost")}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 0 {
		t.Fatalf("ambiguous send delivered buttons: %+v", fake.buttons)
	}
	var closedBy string
	if err := pg.QueryRow(`SELECT closed_by FROM chat_bridge_approvals WHERE pending_id=$1`, pending).Scan(&closedBy); err != nil || closedBy != "send-ambiguous" {
		t.Fatalf("closed_by = %q err=%v, want send-ambiguous", closedBy, err)
	}
	fake.sendButtonErr = nil
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 0 {
		t.Fatalf("ambiguous send was retried: %+v", fake.buttons)
	}
	var rows int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM chat_bridge_approvals WHERE pending_id=$1`, pending).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("approval rows = %d, err=%v; want no retry row", rows, err)
	}
}

func TestChatBridgeApprovalInterruptedSendIsAmbiguous(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"100"},
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	pending, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })

	// Simulate a process stop after the reservation was written but before
	// its message id could be stored. The send may or may not have happened.
	cfg := map[string]any{"bot_token": "x"}
	connection := chatBridgeApprovalConnection(fake, cfg, s.sandboxMode)
	id, created, err := pg.CreateChatBridgeApproval(ctx, fakeBridgeKind, "100", pending, "interrupted-hash", "text", connection, time.Now().Add(time.Hour))
	if err != nil || !created {
		t.Fatalf("create interrupted push = id %d created %v err %v", id, created, err)
	}
	if _, err := pg.Exec(`UPDATE chat_bridge_approvals SET created_at=NOW()-INTERVAL '3 minutes' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 0 {
		t.Fatalf("interrupted send was retried: %+v", fake.buttons)
	}
	var closedBy string
	if err := pg.QueryRow(`SELECT closed_by FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&closedBy); err != nil || closedBy != "send-ambiguous" {
		t.Fatalf("closed_by = %q err=%v, want send-ambiguous", closedBy, err)
	}
}

func TestChatBridgeApprovalMessageStoreFailureRemovesButtons(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	pending, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })

	// Force the post-send message-id update to fail. The delivered message
	// must not keep buttons that the database can never validate.
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	fn := "fail_approval_msg_" + suffix
	trigger := "fail_approval_msg_trg_" + suffix
	if _, err := pg.Exec(`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced message id failure'; END; $$`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DROP TRIGGER IF EXISTS ` + trigger + ` ON chat_bridge_approvals`)
		_, _ = pg.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
	})
	if _, err := pg.Exec(`CREATE TRIGGER ` + trigger + ` BEFORE UPDATE OF message_id ON chat_bridge_approvals FOR EACH ROW EXECUTE FUNCTION ` + fn + `()`); err != nil {
		t.Fatal(err)
	}

	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 {
		t.Fatalf("pushes = %d, want 1", len(fake.buttons))
	}
	msgID := fake.buttons[0].messageID
	if got := fake.edits[msgID]; !strings.Contains(got, "The buttons expired. Decide in ARTEX.") {
		t.Fatalf("delivered message was not edited after the store failure: %q", got)
	}
	var closedBy string
	if err := pg.QueryRow(`SELECT closed_by FROM chat_bridge_approvals WHERE pending_id=$1`, pending).Scan(&closedBy); err != nil || closedBy != "send-ambiguous" {
		t.Fatalf("closed_by = %q err=%v, want send-ambiguous", closedBy, err)
	}
	// Delivery succeeded but its id was not recorded. Even after the database
	// recovers, the row must not be retried: the first prompt may be visible.
	if _, err := pg.Exec(`DROP TRIGGER IF EXISTS ` + trigger + ` ON chat_bridge_approvals`); err != nil {
		t.Fatal(err)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 {
		t.Fatalf("delivered-but-unrecorded prompt was sent again: %+v", fake.buttons)
	}
}

func TestChatBridgeApprovalLoopsAreIndependent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()

	slowStarted := make(chan struct{}, 1)
	fastTicks := make(chan struct{}, 16)
	done := make(chan struct{})
	go func() {
		runChatBridgeApprovalLoops(ctx, []string{"slow", "fast"}, time.Millisecond, func(_ context.Context, kind string) {
			if kind == "fast" {
				select {
				case fastTicks <- struct{}{}:
				default:
				}
				return
			}
			select {
			case slowStarted <- struct{}{}:
			default:
			}
			<-release // a slow Discord call, for the duration of the test
		})
		close(done)
	}()

	select {
	case <-slowStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("slow kind never ticked")
	}
	// Discard notifications that were already queued when the slow tick began;
	// only ticks produced while it is blocked prove the loops are independent.
	for {
		select {
		case <-fastTicks:
			continue
		default:
		}
		break
	}
	// The slow kind is stuck in its tick; the fast kind must keep ticking.
	for i := 0; i < 2; i++ {
		select {
		case <-fastTicks:
		case <-time.After(5 * time.Second):
			t.Fatal("fast kind was delayed by the slow kind")
		}
	}

	cancel()
	// Cancellation stops the tickers, but the loops must wait for the tick
	// that is still in flight.
	select {
	case <-done:
		t.Fatal("loops returned before the in-flight tick finished")
	case <-time.After(50 * time.Millisecond):
	}
	unblock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("loops did not stop after ctx cancellation")
	}
}
