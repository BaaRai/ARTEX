package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// Remote approvals of the chat bridges (issue #5, part 3). A pending
// interception request of a task is pushed to every chat that selected the
// task, with Allow and Block buttons. A target request in required-sandbox
// mode also gets an explicit Allow + egress choice with a preview of the host
// and recorded addresses, so the chat never combines the gate decision with a
// durable egress grant without being asked. A press goes through the same
// Interceptor.DecideBeforeRelease path as the web UI's buttons, with the chat
// user recorded as the approver; when that decision rolls back before
// committing, the buttons are restored so a chat-only approver can retry or
// choose gate-only Allow.
//
// The buttons carry a one-time nonce: 16 random bytes, of which only the
// SHA-256 is stored (chat_bridge_approvals). A press counts once, from the
// chat and message the buttons were sent to, before they expire, and only
// for a sender the Router let through (an allowed chat, and in a group an
// allowed user). The nonce is spent in the same statement that checks it, so
// two presses, or a press and the request being decided in ARTEX, cannot
// both act. Buttons whose request was decided elsewhere, or that expired, are
// removed from the message by the same loop that pushes.

const (
	// chatBridgeApprovalTTL is how long the buttons of a push work.
	chatBridgeApprovalTTL = 30 * time.Minute
	// chatBridgeApprovalTick is how often pending requests are looked for.
	chatBridgeApprovalTick = 3 * time.Second
	// chatBridgeApprovalBatch caps the pushes and closes of one tick.
	chatBridgeApprovalBatch = 20
	// chatBridgeApprovalExcerpt caps the request excerpt (share_text only).
	chatBridgeApprovalExcerpt = 300
	// callback data: "ap:<nonce>:<action>"
	approvalDataPrefix = "ap"

	approvalActionAllow       = "a"
	approvalActionAllowEgress = "e"
	approvalActionBlock       = "d"
)

// runChatBridgeApprovals pushes and closes approval messages until ctx ends.
// Every registered bridge kind gets its own ticker loop, so a slow delivery on
// one bridge (a Discord REST call, say) does not delay the others. The loops
// are joined when ctx ends.
func (s *Server) runChatBridgeApprovals(ctx context.Context) {
	runChatBridgeApprovalLoops(ctx, chatbridge.Kinds(), chatBridgeApprovalTick, s.chatBridgeApprovalTick)
}

// runChatBridgeApprovalLoops runs tick for each kind on its own ticker, first
// after one interval, until ctx ends, then waits for the loops to return. A
// tick that blocks only holds up its own kind.
func runChatBridgeApprovalLoops(ctx context.Context, kinds []string, every time.Duration, tick func(context.Context, string)) {
	var wg sync.WaitGroup
	for _, kind := range kinds {
		wg.Add(1)
		go func(kind string) {
			defer wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					tick(ctx, kind)
				}
			}
		}(kind)
	}
	wg.Wait()
}

// chatBridgeApprovalTick runs one round for a bridge: close what stopped
// being actionable, then push what is new.
func (s *Server) chatBridgeApprovalTick(ctx context.Context, kind string) {
	tr, cfg, b, err := s.chatBridges.openBridge(ctx, kind)
	if err != nil {
		return // off, not configured, or unreadable: the poller reports it
	}
	connection := chatBridgeApprovalConnection(tr, cfg, s.sandboxMode)
	allowLegacy := s.chatBridgeAllowLegacy(kind)
	s.closeChatBridgeApprovals(ctx, kind, tr, cfg, b, connection, allowLegacy)
	s.pushChatBridgeApprovals(ctx, kind, tr, cfg, b, connection, allowLegacy)
}

// chatBridgeAllowLegacy accepts Telegram approval rows written before
// connection tracking (empty connection) only outside required-sandbox mode.
// Such a row predates the egress notice and the explicit egress choice, so in
// required mode it is closed and replaced by a fresh prompt with the current
// disclosure.
func (s *Server) chatBridgeAllowLegacy(kind string) bool {
	return kind == chatbridge.KindTelegram && s.sandboxMode != sandbox.ModeRequired
}

// chatBridgeConnection fingerprints the credential and destination of a
// transport. It binds runner updates to the connection that received them, so
// a deferred answer or button press cannot follow a later relay or bot
// replacement. It is a one-way hash; the token is not stored.
func chatBridgeConnection(tr chatbridge.Transport, cfg map[string]any) string {
	h := sha256.New()
	for _, group := range []struct {
		name string
		keys []string
	}{{"destination", tr.DestinationKeys()}, {"secret", tr.SecretKeys()}} {
		for _, key := range group.keys {
			value, _ := cfg[key].(string)
			// cfgString trims values when the transport uses them, so the
			// fingerprint must do the same. A whitespace-only secret edit
			// keeps the session and cursor; it must keep approvals too.
			value = strings.TrimSpace(value)
			if group.name == "destination" {
				value = chatbridge.NormalizeDestination(tr.Kind(), key, value)
			}
			fmt.Fprintf(h, "%s:%d:%s=%d:%s\n", group.name, len(key), key, len(value), value)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// chatBridgeApprovalConnection binds an approval row to the transport
// connection and the sandbox mode its text was rendered under. A mode change
// or upgrade closes open prompts once and lets the still-pending request be
// re-pushed with the current egress disclosure.
func chatBridgeApprovalConnection(tr chatbridge.Transport, cfg map[string]any, sandboxMode string) string {
	h := sha256.New()
	fmt.Fprintf(h, "sandbox:%d:%s\nconnection:%s\n", len(sandboxMode), sandboxMode, chatBridgeConnection(tr, cfg))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) pushChatBridgeApprovals(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any, b *db.ChatBridge, connection string, allowLegacy bool) {
	tag := chatBridgeLogTag(kind)
	// Push only where someone can press: an allowed chat, and for a group
	// (or a chat of unknown type) only when at least one user is allowed.
	pushes, err := s.m.PG().ChatBridgeApprovalsToPush(ctx, kind, b.AllowedChats, len(b.AllowedUsers) > 0, connection, allowLegacy, chatBridgeApprovalBatch)
	if err != nil {
		log.Printf("%s list approval requests to push: %v", tag, err)
		return
	}
	for _, p := range pushes {
		nonce, err := newApprovalNonce()
		if err != nil {
			log.Printf("%s approval nonce: %v", tag, err)
			return
		}
		text := s.approvalMessage(p, b.ShareText)
		nonceHash := approvalNonceHash(nonce)
		expires := time.Now().Add(chatBridgeApprovalTTL)
		// A previous send may have failed before Discord returned a message
		// id. Reopen that row so a restored connection can deliver the same
		// request without accumulating a new row on every tick.
		id, retried, err := s.m.PG().RetryChatBridgeApproval(ctx, kind, p.ChatID, p.PendingID, connection, nonceHash, text, allowLegacy, expires)
		if err != nil {
			log.Printf("%s retry approval push of request %d: %v", tag, p.PendingID, err)
			continue
		}
		if !retried {
			var created bool
			id, created, err = s.m.PG().CreateChatBridgeApproval(ctx, kind, p.ChatID, p.PendingID, nonceHash, text, connection, expires)
			if err != nil {
				log.Printf("%s record approval push of request %d: %v", tag, p.PendingID, err)
				continue
			}
			if !created {
				continue // pushed by someone else in the meantime
			}
		}
		buttons := []chatbridge.Button{{Text: "Allow", Data: approvalData(nonce, approvalActionAllow)}}
		if s.sandboxMode == sandbox.ModeRequired && p.TargetKey != "" {
			buttons = append(buttons, chatbridge.Button{Text: "Allow + egress", Data: approvalData(nonce, approvalActionAllowEgress)})
		}
		buttons = append(buttons, chatbridge.Button{Text: "Block", Data: approvalData(nonce, approvalActionBlock)})
		sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
		msgID, err := tr.SendButtons(sendCtx, cfg, p.ChatID, text, [][]chatbridge.Button{buttons})
		cancel()
		if err != nil {
			reason := "send-ambiguous"
			if chatbridge.DeliveryRetryable(err) {
				reason = "send-failed"
			}
			log.Printf("%s approval request %d to chat %s not sent (%s): %v", tag, p.PendingID, p.ChatID, reason, err)
			_, _ = s.m.PG().CloseChatBridgeApproval(ctx, id, reason)
			continue
		}
		if err := s.m.PG().SetChatBridgeApprovalMessage(ctx, id, msgID); err != nil {
			log.Printf("%s store message of approval request %d: %v", tag, p.PendingID, err)
			// The message was delivered but its id could not be stored, so
			// the row can never accept a press. Close it and remove the
			// buttons from the delivered message instead of leaving
			// live-looking controls that cannot work.
			_, _ = s.m.PG().CloseChatBridgeApproval(ctx, id, "send-ambiguous")
			if msgID != "" {
				sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
				if editErr := tr.EditText(sendCtx, cfg, p.ChatID, msgID, text+"\n\nThe buttons expired. Decide in ARTEX."); editErr != nil {
					log.Printf("%s remove buttons of unsaved approval message %s in chat %s: %v", tag, msgID, p.ChatID, editErr)
				}
				cancel()
			}
			continue
		}
		log.Printf("%s approval request %d of task %s sent to chat %s", tag, p.PendingID, p.TaskID, p.ChatID)
	}
}

func (s *Server) closeChatBridgeApprovals(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any, b *db.ChatBridge, connection string, allowLegacy bool) {
	tag := chatBridgeLogTag(kind)
	rows, err := s.m.PG().ChatBridgeApprovalsToClose(ctx, kind, connection, allowLegacy, chatBridgeApprovalBatch)
	if err != nil {
		log.Printf("%s list approval messages to close: %v", tag, err)
		return
	}
	for _, a := range rows {
		reason, outcome := "expired", "The buttons expired. Decide in ARTEX."
		switch {
		case a.MessageID == "":
			// The process may have stopped after the chat app accepted the
			// message but before its id was stored. Treat it as ambiguous:
			// resending could show a duplicate prompt.
			reason, outcome = "send-ambiguous", ""
		case a.PendingStatus != "pending":
			reason, outcome = "decided", "Decided in ARTEX: "+approvalStatusWord(a.PendingStatus)+"."
		}
		mismatch := a.Connection != "" && a.Connection != connection
		unbound := a.Connection == "" && !allowLegacy
		if mismatch && a.PendingStatus == "pending" {
			reason = "connection-changed"
		}
		if unbound && a.MessageID != "" && a.PendingStatus == "pending" {
			// The legacy row was sent but cannot be proven to belong to
			// this destination or to carry the current disclosure. Close
			// it and let the current connection issue a fresh button for
			// the still-pending request.
			reason = "connection-changed"
		}
		closed, err := s.m.PG().CloseChatBridgeApproval(ctx, a.ID, reason)
		if err != nil || !closed {
			continue // a press was first
		}
		if mismatch || unbound {
			// The row's bot/API endpoint was replaced, or it cannot be
			// proven (a non-Telegram row without a connection). Do not
			// disclose the stored message to a different destination; the
			// closed row also makes its buttons unusable. Telegram rows
			// written before connection tracking keep the old cleanup.
			log.Printf("%s approval message %s in chat %s closed without edit: connection changed", tag, a.MessageID, a.ChatID)
			continue
		}
		if outcome == "" {
			continue // there is no message to edit
		}
		if !slices.Contains(b.AllowedChats, a.ChatID) {
			// The chat was removed after the push. Do not send its stored
			// message there again; the closed row disables the buttons.
			log.Printf("%s approval message %s in chat %s closed without edit: chat is no longer allowed", tag, a.MessageID, a.ChatID)
			continue
		}
		sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
		if err := tr.EditText(sendCtx, cfg, a.ChatID, a.MessageID, a.MessageText+"\n\n"+outcome); err != nil {
			log.Printf("%s close approval message %s in chat %s: %v", tag, a.MessageID, a.ChatID, err)
		}
		cancel()
	}
}

// bridgeApprovalPress handles a press on Allow, Allow + egress or Block.
func (s *Server) bridgeApprovalPress(ctx context.Context, req chatbridge.Request) chatbridge.CallbackReply {
	tag := chatBridgeLogTag(req.Kind)
	nonce, action, ok := parseApprovalData(req.Args)
	if !ok || s.m.interceptor == nil {
		return chatbridge.CallbackReply{Toast: "This button is not recognized."}
	}
	allow := action != approvalActionBlock
	grantEgress := action == approvalActionAllowEgress
	if grantEgress && s.sandboxMode != sandbox.ModeRequired {
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	// The poller authorized this batch with the allowlist it read at the time.
	// Re-read the bridge before spending the button: a member removed, a chat
	// unlisted, or the bridge disabled since that snapshot must not count. The
	// consume statement below also requires this exact config_version, so a
	// save between this read and the press is refused instead of raced.
	b, err := s.m.PG().ChatBridgeByKind(ctx, req.Kind)
	if err != nil || !b.Enabled || !stillAllowed(b, req) {
		log.Printf("%s refused approval press in chat %s from user %s: bridge access changed", tag, req.ChatID, req.UserID)
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	tr, ok := s.chatBridges.transport(req.Kind)
	if !ok {
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	var currentCfg map[string]any
	if err := json.Unmarshal(b.Config, &currentCfg); err != nil {
		log.Printf("%s read connection for approval press in chat %s: %v", tag, req.ChatID, err)
		return chatbridge.CallbackReply{Toast: "Could not check the button. Try again."}
	}
	transportConnection := chatBridgeConnection(tr, currentCfg)
	if req.Connection != "" && req.Connection != transportConnection {
		log.Printf("%s refused approval press in chat %s from user %s: connection changed", tag, req.ChatID, req.UserID)
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	connection := chatBridgeApprovalConnection(tr, currentCfg, s.sandboxMode)
	by := bridgeApprover(req)
	a, err := s.m.PG().UseChatBridgeApproval(ctx, req.Kind, req.ChatID, req.MessageID, approvalNonceHash(nonce), by, b.ConfigVersion, connection, s.chatBridgeAllowLegacy(req.Kind))
	if err != nil {
		log.Printf("%s check approval button in chat %s: %v", tag, req.ChatID, err)
		return chatbridge.CallbackReply{Toast: "Could not check the button. Try again."}
	}
	if a == nil {
		// Unknown, used, expired, or pressed in another chat or message.
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	var outcome, recoverToast, recoverOutcome string
	granted := false
	grantFailed := false
	err = s.m.interceptor.DecideBeforeRelease(a.PendingID, allow, by, "chat "+req.Kind+":"+req.ChatID, func(tx *sql.Tx, taskID int64, target db.InterceptTarget) error {
		if !allow || !grantEgress || taskID <= 0 || s.sandboxMode != sandbox.ModeRequired {
			return nil
		}
		if _, err := s.grantPinnedTarget(tx, taskID, target); err != nil {
			grantFailed = true
			return fmt.Errorf("%s", egressGrantErrorLabel)
		}
		granted = true
		return nil
	})
	switch {
	case err == nil:
		verb := map[bool]string{true: "Allowed", false: "Blocked"}[allow]
		if granted {
			verb = "Allowed with egress"
		}
		outcome = verb + " by " + bridgeUserLabel(req) + "."
		log.Printf("%s user %s in chat %s %s approval request %d", tag, req.UserID, req.ChatID, strings.ToLower(verb), a.PendingID)
	case errors.Is(err, intercept.ErrAlreadyDecided):
		outcome = "Already decided in ARTEX."
	case grantFailed:
		recoverToast = "Could not allow with egress: the task's egress access was not saved. Try again or press Allow without egress."
		recoverOutcome = "Could not allow with egress: the task's egress access was not saved. Decide in ARTEX."
	case errors.Is(err, db.ErrTargetPinEmpty):
		recoverToast = "Could not allow: the request lists no resolved address. Try Block or decide in ARTEX."
		recoverOutcome = "Could not allow: the request lists no resolved address. Decide in ARTEX."
	default:
		log.Printf("%s decide approval request %d from chat %s: %v", tag, a.PendingID, req.ChatID, err)
		recoverToast = "Could not record the decision. Try again or decide in ARTEX."
		recoverOutcome = "Could not record the decision. Decide in ARTEX."
	}
	if recoverToast != "" {
		// The decision transaction rolled back, so the request is still
		// pending. Restore the buttons and leave the message alone so the
		// chat approver can retry or choose gate-only Allow.
		reopened, rerr := s.m.PG().ReopenChatBridgeApproval(ctx, a.ID, by)
		if rerr != nil {
			log.Printf("%s restore approval request %d from chat %s: %v", tag, a.PendingID, req.ChatID, rerr)
		}
		if reopened {
			log.Printf("%s restored approval request %d from chat %s after a rolled-back decision", tag, a.PendingID, req.ChatID)
			return chatbridge.CallbackReply{Toast: recoverToast}
		}
		outcome = recoverOutcome
	}
	return chatbridge.CallbackReply{Toast: outcome, Edit: a.MessageText + "\n\n" + outcome}
}

// approvalMessage is the text of a push: fixed wording and identifiers. The
// request itself and the rule's or judge's reason are free-form, so they go
// out only with share_text, filtered.
func (s *Server) approvalMessage(p db.ChatBridgePush, share bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Approval needed · task #%s\nTool: %s", p.TaskID, oneLine(p.ToolName))
	if p.AgentName != "" {
		fmt.Fprintf(&b, " · %s", oneLine(p.AgentName))
	}
	if p.TargetKey != "" {
		fmt.Fprintf(&b, "\nTarget: %s", oneLine(p.TargetKey))
		if s.sandboxMode == sandbox.ModeRequired {
			host, addrs := approvalGrantPreview(p)
			if len(addrs) == 0 {
				fmt.Fprintf(&b, "\nEgress grant: %s: no address was shown", oneLine(host))
			} else {
				fmt.Fprintf(&b, "\nEgress grant: %s: %s", oneLine(host), oneLine(strings.Join(addrs, ", ")))
			}
			b.WriteString("\nAllow only clears this request. Allow + egress also adds the exact host and the addresses shown to the task's egress scope. Those scope rows stay until withdrawn; the proxy may later connect to a new address for that name, and the grant is not limited to the pin's port. An address looked up after you press is not included.")
		}
	}
	risk := intercept.ScoreRisk(p.ToolName, p.ToolInput)
	fmt.Fprintf(&b, "\nRisk: %s (%d)", risk.Level, risk.Score)
	if share {
		secrets := s.bridgeTaskSecrets(p.TaskID)
		if input := chatbridge.SafeText(oneLine(string(p.ToolInput)), secrets, chatBridgeApprovalExcerpt); input != "" && input != "{}" {
			fmt.Fprintf(&b, "\nRequest: %s", input)
		}
		if reason := chatbridge.SafeText(oneLine(p.Reason), secrets, chatBridgeApprovalExcerpt); reason != "" {
			fmt.Fprintf(&b, "\nReason: %s", reason)
		}
	}
	if link := s.bridgeApprovalsLink(); link != "" {
		fmt.Fprintf(&b, "\nDetails: %s", link)
	}
	fmt.Fprintf(&b, "\nThe buttons work once and expire in %d minutes.", int(chatBridgeApprovalTTL/time.Minute))
	return b.String()
}

// approvalGrantPreview returns the host and the addresses the request displayed
// for the task-egress preview. The addresses are the ones the approval will
// actually write, unlike a later lookup or an address carried from an older pin.
func approvalGrantPreview(p db.ChatBridgePush) (string, []string) {
	host := p.TargetKey
	var audit db.InterceptAudit
	if len(p.Audit) > 0 && json.Unmarshal(p.Audit, &audit) == nil {
		for _, t := range audit.Targets {
			if t.Host == "" {
				continue
			}
			addrs := make([]string, 0, len(t.ResolvedIPs))
			for _, ip := range t.ResolvedIPs {
				if ip = strings.TrimSpace(ip); ip != "" {
					addrs = append(addrs, ip)
				}
			}
			return t.Host, addrs
		}
	}
	return host, nil
}

func (s *Server) bridgeApprovalsLink() string {
	base := trimTrailingSlash(notifyPublicBaseURL(s.m.PG()))
	if base == "" {
		return ""
	}
	return base + "/system/intercept/approvals"
}

// bridgeApprover is the approver recorded with the decision, next to the
// web UI's account name: the chat app and the user's stable id.
func bridgeApprover(req chatbridge.Request) string {
	return req.Kind + ":" + req.UserID
}

func bridgeUserLabel(req chatbridge.Request) string {
	if req.UserName != "" {
		return "@" + req.UserName
	}
	return "user " + req.UserID
}

func approvalStatusWord(status string) string {
	switch status {
	case "allowed":
		return "allowed"
	case "denied":
		return "blocked"
	case "timeout":
		return "timed out"
	default:
		return strings.ReplaceAll(status, "_", " ")
	}
}

func newApprovalNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func approvalNonceHash(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}

func approvalData(nonce, action string) string {
	return approvalDataPrefix + ":" + nonce + ":" + action
}

func parseApprovalData(data string) (nonce, action string, ok bool) {
	parts := strings.Split(data, ":")
	if len(parts) != 3 || parts[0] != approvalDataPrefix || len(parts[1]) != 22 {
		return "", "", false
	}
	switch parts[2] {
	case approvalActionAllow, approvalActionAllowEgress, approvalActionBlock:
		return parts[1], parts[2], true
	}
	return "", "", false
}
