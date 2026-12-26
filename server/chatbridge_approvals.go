package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Remote approvals of the chat bridges (issue #5, part 3). A pending
// interception request of a task is pushed to every chat that selected the
// task, with Allow and Block buttons. A press goes through the same
// Interceptor.Decide as the web UI's buttons, with the chat user recorded as
// the approver.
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
	// callback data: "ap:<nonce>:<a|d>"
	approvalDataPrefix = "ap"
)

// runChatBridgeApprovals pushes and closes approval messages until ctx ends.
func (s *Server) runChatBridgeApprovals(ctx context.Context) {
	t := time.NewTicker(chatBridgeApprovalTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for _, kind := range chatbridge.Kinds() {
			s.chatBridgeApprovalTick(ctx, kind)
		}
	}
}

// chatBridgeApprovalTick runs one round for a bridge: close what stopped
// being actionable, then push what is new.
func (s *Server) chatBridgeApprovalTick(ctx context.Context, kind string) {
	tr, cfg, b, err := s.chatBridges.openBridge(ctx, kind)
	if err != nil {
		return // off, not configured, or unreadable: the poller reports it
	}
	s.closeChatBridgeApprovals(ctx, kind, tr, cfg)
	s.pushChatBridgeApprovals(ctx, kind, tr, cfg, b)
}

// approvalCooldownKey identifies the bridge configuration a rate limit
// belongs to: the kind plus the configuration identity, a hash of the
// credential and destination fields, which carries the bot token. Replacing a
// rate-limited bot with a working one changes the key, so the old bot's
// deadline does not hold back the new bot, which the service may limit
// independently. The hash keeps the token itself out of the map. The
// identity is the same one the database scopes the recorded deadline to.
func approvalCooldownKey(kind string, cfg map[string]any) string {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return kind
	}
	identity, err := db.ChatBridgeConfigIdentity(kind, raw)
	if err != nil {
		return kind
	}
	return kind + ":" + identity
}

// approvalSendCoolingDown reports whether a bridge-wide rate limit is
// still in force for key. The deadline lives on the Server, not in one
// tick, so a wait the service asked for is honoured by later ticks too:
// send_retry_at alone protects only the row that was refused, and the next
// tick would otherwise claim another row's attempt during the same limit.
// The recorded deadline is also read back from the database each tick
// (ChatBridgeApprovalCooldown), so a replacement server recovers a wait
// this process never saw.
func (s *Server) approvalSendCoolingDown(key string) bool {
	s.approvalCooldownMu.Lock()
	defer s.approvalCooldownMu.Unlock()
	until, ok := s.approvalCooldown[key]
	if !ok {
		return false
	}
	if !time.Now().Before(until) {
		delete(s.approvalCooldown, key)
		return false
	}
	return true
}

// noteApprovalRateLimit records a bridge-wide not-before deadline from a
// rate-limited send, keeping the later deadline when one is already set.
func (s *Server) noteApprovalRateLimit(key string, wait time.Duration) {
	if wait <= 0 {
		return
	}
	until := time.Now().Add(wait)
	s.approvalCooldownMu.Lock()
	defer s.approvalCooldownMu.Unlock()
	if s.approvalCooldown == nil {
		s.approvalCooldown = map[string]time.Time{}
	}
	if until.After(s.approvalCooldown[key]) {
		s.approvalCooldown[key] = until
	}
}

// closeSendFailedApproval records a failed send, retrying the close once on
// error. The close carries the wait the service asked for (retry_after);
// if it is dropped, the row stays open and the stale-send sweep later
// closes it with no wait, shortening a long rate limit. A close that
// reports false without an error (a press, another closer, or a stored
// message was first) is final and is not retried.
func closeSendFailedApproval(closeFn func() (bool, error)) (bool, error) {
	closed, err := closeFn()
	if err == nil {
		return closed, nil
	}
	return closeFn()
}

func (s *Server) pushChatBridgeApprovals(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any, b *db.ChatBridge) {
	tag := chatBridgeLogTag(kind)
	// A bridge-wide rate limit outlives the tick that hit it: claim no new
	// attempt until the wait the service asked for has passed. The
	// in-memory deadline covers this process; the recorded deadline covers
	// a wait hit before a restart or by another server, so read it back
	// too. A replaced bot token clears the recorded waits on save and
	// changes the in-memory key, so neither gate holds the new bot back.
	identity, err := db.ChatBridgeConfigIdentity(kind, b.Config)
	if err != nil {
		log.Printf("%s approval cooldown identity: %v", tag, err)
		return
	}
	cooldownKey := kind + ":" + identity
	if s.approvalSendCoolingDown(cooldownKey) {
		return
	}
	if until, err := s.m.PG().ChatBridgeApprovalCooldown(ctx, kind, identity); err != nil {
		log.Printf("%s read approval rate-limit deadline: %v", tag, err)
		return
	} else if time.Now().Before(until) {
		s.noteApprovalRateLimit(cooldownKey, time.Until(until))
		return
	}
	// Push only where someone can press: an allowed chat, and for a group
	// (or a chat of unknown type) only when at least one user is allowed.
	pushes, err := s.m.PG().ChatBridgeApprovalsToPush(ctx, kind, b.AllowedChats, len(b.AllowedUsers) > 0, chatBridgeApprovalBatch)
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
		id, attempts, created, err := s.m.PG().CreateChatBridgeApproval(ctx, kind, p.ChatID, p.PendingID, approvalNonceHash(nonce), text, time.Now().Add(chatBridgeApprovalTTL), b.ConfigVersion)
		if err != nil {
			log.Printf("%s record approval push of request %d: %v", tag, p.PendingID, err)
			continue
		}
		if !created {
			continue // pushed by someone else in the meantime
		}
		// The claim is linearizable against a save, but a save can still
		// commit between the claim and the send: a chat removed, the
		// bridge disabled, or share_text turned off in that window must
		// not receive a push built under the old configuration. Recheck
		// the version right before sending and abandon the attempt as
		// send-failed when it moved, so the pair is retried under the
		// current configuration instead of disclosed under the old one.
		// Nothing was sent, so the abandoned claim is refunded: even a
		// harmless save that only bumped the version must not spend the
		// pair's final attempt.
		if fresh, err := s.m.PG().ChatBridgeByKind(ctx, kind); err != nil || !fresh.Enabled || fresh.ConfigVersion != b.ConfigVersion {
			log.Printf("%s approval request %d not sent: bridge configuration changed after the claim", tag, p.PendingID)
			if _, err := closeSendFailedApproval(func() (bool, error) {
				return s.m.PG().CloseChatBridgeApproval(ctx, id, attempts, "send-failed", 0, identity, true)
			}); err != nil {
				log.Printf("%s record abandoned approval push of request %d: %v", tag, p.PendingID, err)
			}
			continue
		}
		sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
		msgID, err := tr.SendButtons(sendCtx, cfg, p.ChatID, text, [][]chatbridge.Button{{
			{Text: "Allow", Data: approvalData(nonce, true)},
			{Text: "Block", Data: approvalData(nonce, false)},
		}})
		cancel()
		if err != nil {
			log.Printf("%s approval request %d to chat %s not sent: %v", tag, p.PendingID, p.ChatID, err)
			// A rate limit carries the wait the service asked for. Record
			// it with the failure so the retry is not released early and
			// the attempt budget is not burned while sends are refused;
			// waiting past the buttons' lifetime is pointless, so cap it
			// there. The limit is not specific to this chat, so stop the
			// batch instead of spending the other pushes' attempts too.
			var ra *chatbridge.RetryAfterError
			var retryAfter time.Duration
			if errors.As(err, &ra) {
				retryAfter = min(max(ra.After, 0), chatBridgeApprovalTTL)
				// The limit is bridge-wide, so remember it past this
				// tick: later ticks claim nothing until it passes.
				s.noteApprovalRateLimit(cooldownKey, retryAfter)
				// Record the wait before closing the row, so it
				// survives an interrupted close and a replacement
				// server can recover the bridge-wide deadline. Retry
				// once, like the close: a dropped write would leave
				// only this process's in-memory deadline. Once the
				// record lands, the row wait is already correct, the
				// stored wait or the NULL a replacement save wrote
				// after it, so the close carries no wait of its own:
				// passing the positive delay again would restore the
				// old bot's wait for its replacement. When the record
				// itself failed, the close still carries the wait,
				// fenced by the identity inside the close, so a
				// replacement in between drops it there instead.
				_, err := closeSendFailedApproval(func() (bool, error) {
					return s.m.PG().RecordChatBridgeApprovalRetryAfter(ctx, kind, identity, id, attempts, retryAfter)
				})
				if err != nil {
					log.Printf("%s record rate-limit wait of request %d: %v", tag, p.PendingID, err)
				} else {
					retryAfter = 0
				}
			}
			// The close records retryAfter on the row when the record
			// above could not, and refunds a refused claim so the wait
			// does not spend an attempt; retry it once rather than
			// dropping either to the stale-send sweep, and log if it
			// still fails.
			if _, err := closeSendFailedApproval(func() (bool, error) {
				return s.m.PG().CloseChatBridgeApproval(ctx, id, attempts, "send-failed", retryAfter, identity, ra != nil)
			}); err != nil {
				log.Printf("%s record failed approval push of request %d: %v", tag, p.PendingID, err)
			}
			if ra != nil {
				return
			}
			continue
		}
		if err := s.m.PG().SetChatBridgeApprovalMessage(ctx, id, attempts, msgID); err != nil {
			if errors.Is(err, db.ErrChatBridgeApprovalNotStored) {
				// The row was closed or re-armed while the send was in
				// flight. The message id stays unstored on purpose, so
				// the send-failed retry re-pushes with a rotated nonce
				// instead of leaving dead buttons on this message.
				log.Printf("%s approval request %d message not stored, row closed or re-armed during send", tag, p.PendingID)
			} else {
				log.Printf("%s store message of approval request %d: %v", tag, p.PendingID, err)
			}
			continue
		}
		log.Printf("%s approval request %d of task %s sent to chat %s", tag, p.PendingID, p.TaskID, p.ChatID)
	}
}

func (s *Server) closeChatBridgeApprovals(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any) {
	tag := chatBridgeLogTag(kind)
	rows, err := s.m.PG().ChatBridgeApprovalsToClose(ctx, kind, chatBridgeApprovalBatch)
	if err != nil {
		log.Printf("%s list approval messages to close: %v", tag, err)
		return
	}
	for _, a := range rows {
		reason, outcome := "expired", "The buttons expired. Decide in ARTEX."
		switch {
		case a.MessageID == "":
			reason, outcome = "send-failed", ""
		case a.PendingStatus != "pending":
			reason, outcome = "decided", "Decided in ARTEX: "+approvalStatusWord(a.PendingStatus)+"."
		}
		closed, err := s.m.PG().CloseChatBridgeApproval(ctx, a.ID, a.SendAttempts, reason, 0, "", false)
		if err != nil || !closed || outcome == "" {
			continue // a press was first, or there is no message to edit
		}
		sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
		if err := tr.EditText(sendCtx, cfg, a.ChatID, a.MessageID, a.MessageText+"\n\n"+outcome); err != nil {
			log.Printf("%s close approval message %s in chat %s: %v", tag, a.MessageID, a.ChatID, err)
		}
		cancel()
	}
}

// bridgeApprovalPress handles a press on Allow or Block.
func (s *Server) bridgeApprovalPress(ctx context.Context, req chatbridge.Request) chatbridge.CallbackReply {
	tag := chatBridgeLogTag(req.Kind)
	nonce, allow, ok := parseApprovalData(req.Args)
	if !ok || s.m.interceptor == nil {
		return chatbridge.CallbackReply{Toast: "This button is not recognized."}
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
	by := bridgeApprover(req)
	a, err := s.m.PG().UseChatBridgeApproval(ctx, req.Kind, req.ChatID, req.MessageID, approvalNonceHash(nonce), by, b.ConfigVersion)
	if err != nil {
		log.Printf("%s check approval button in chat %s: %v", tag, req.ChatID, err)
		return chatbridge.CallbackReply{Toast: "Could not check the button. Try again."}
	}
	if a == nil {
		// Unknown, used, expired, or pressed in another chat or message.
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	verb := map[bool]string{true: "Allowed", false: "Blocked"}[allow]
	var outcome string
	err = s.m.interceptor.Decide(a.PendingID, allow, by, "chat "+req.Kind+":"+req.ChatID)
	switch {
	case err == nil:
		outcome = verb + " by " + bridgeUserLabel(req) + "."
		log.Printf("%s user %s in chat %s %s approval request %d", tag, req.UserID, req.ChatID, strings.ToLower(verb), a.PendingID)
	case errors.Is(err, intercept.ErrAlreadyDecided):
		outcome = "Already decided in ARTEX."
	case errors.Is(err, db.ErrTargetPinEmpty):
		outcome = "Could not allow: the request lists no resolved address. Decide in ARTEX."
	default:
		log.Printf("%s decide approval request %d from chat %s: %v", tag, a.PendingID, req.ChatID, err)
		outcome = "Could not record the decision. Decide in ARTEX."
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
	}
	risk := intercept.ScoreRisk(p.ToolName, p.ToolInput)
	fmt.Fprintf(&b, "\nRisk: %s (%d)", risk.Level, risk.Score)
	if share {
		secrets := s.bridgeTaskSecrets(p.TaskID)
		if input := chatbridge.SafeText(oneLine(string(p.ToolInput)), secrets, chatBridgeApprovalExcerpt); input != "" && input != "{}" {
			fmt.Fprintf(&b, "\nRequest: %s", input)
		}
		if reason := approvalReasonExcerpt(p, secrets); reason != "" {
			fmt.Fprintf(&b, "\nReason: %s", reason)
		}
	}
	if link := s.bridgeApprovalsLink(); link != "" {
		fmt.Fprintf(&b, "\nDetails: %s", link)
	}
	fmt.Fprintf(&b, "\nThe buttons work once and expire in %d minutes.", int(chatBridgeApprovalTTL/time.Minute))
	return b.String()
}

func approvalReasonExcerpt(p db.ChatBridgePush, secrets []string) string {
	if p.TargetKey == "" {
		return chatbridge.SafeText(oneLine(p.Reason), secrets, chatBridgeApprovalExcerpt)
	}
	lines := strings.Split(p.Reason, "\n")
	if len(lines) >= 6 &&
		strings.HasPrefix(lines[0], "Title: ") &&
		strings.HasPrefix(lines[1], "Action: ") &&
		strings.HasPrefix(lines[2], "Destination: ") &&
		strings.HasPrefix(lines[3], "Flagged value: ") &&
		strings.HasPrefix(lines[4], "Location: ") &&
		strings.HasPrefix(lines[5], "Reason: ") {
		lines = lines[5:]
	} else if len(lines) > 0 && strings.HasPrefix(lines[0], "Title: ") {
		for _, line := range lines {
			if strings.HasPrefix(line, "Reason: ") {
				return chatbridge.SafeText(oneLine(line), secrets, chatBridgeApprovalExcerpt)
			}
		}
		return ""
	}
	return chatbridge.SafeText(oneLine(strings.Join(lines, "\n")), secrets, chatBridgeApprovalExcerpt)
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

func approvalData(nonce string, allow bool) string {
	return approvalDataPrefix + ":" + nonce + ":" + map[bool]string{true: "a", false: "d"}[allow]
}

func parseApprovalData(data string) (nonce string, allow, ok bool) {
	parts := strings.Split(data, ":")
	if len(parts) != 3 || parts[0] != approvalDataPrefix || len(parts[1]) != 22 {
		return "", false, false
	}
	switch parts[2] {
	case "a":
		return parts[1], true, true
	case "d":
		return parts[1], false, true
	}
	return "", false, false
}
