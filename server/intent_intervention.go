package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const maxWorkerMessageBytes = 64 << 10

func validWorkerMessageRequestID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == ':' {
			continue
		}
		return false
	}
	return true
}

// sendWorkerMessage continues a paused Worker intent with a human-authored message.
// The message is injected as the next turn's input through the same
// resume-from-transcript path the worker uses on a normal resume (ExecuteWithMessage),
// so this reuses the existing pause/resume machinery rather than a bespoke protocol.
// The run happens in a dedicated goroutine outside the worker pool (runDetachedIntent),
// so the message is picked up immediately even when every pool slot is busy — the same
// way the main-agent chat handler starts its run directly. The message is
// persisted on the intent before the run starts (payload
// pending_operator_messages) and taken once the run has claimed the intent, so a
// process restart replays it instead of losing it (at-most-once delivery).
func (s *Server) sendWorkerMessage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad intent id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkerMessageBytes)
	var req struct {
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	message := strings.TrimSpace(req.Message)
	requestID := strings.TrimSpace(req.RequestID)
	if message == "" {
		writeErr(w, http.StatusBadRequest, "Message cannot be empty")
		return
	}
	if len([]rune(message)) > 4000 {
		writeErr(w, http.StatusBadRequest, "Message must not exceed 4000 characters")
		return
	}
	if !validWorkerMessageRequestID(requestID) {
		writeErr(w, http.StatusBadRequest, "request_id must be 1-128 characters of letters, digits, -, _, . or :")
		return
	}

	// Reject non-runnable task lifecycles up front so the caller gets a clear reason
	// instead of a silent no-op. The intent itself must be paused: the UI flow is
	// interrupt (pause) first, then send.
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, http.StatusConflict, "Task is being deleted; cannot send a message to the Worker")
		return
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		writeErr(w, http.StatusConflict, "Task is paused; resume the task before sending a message to the Worker")
		return
	case lifecycle.Queued:
		writeErr(w, http.StatusConflict, "A queued task cannot receive Worker messages")
		return
	case isTerminalStatus(lifecycle.Status):
		writeErr(w, http.StatusConflict, "A terminal task cannot receive Worker messages")
		return
	case s.engine.isSettling(t.ID):
		writeErr(w, http.StatusConflict, "Task is settling; cannot send a message to the Worker")
		return
	}

	node, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if node == nil {
		if inherited, sourceErr := t.Store.GetNodeWithSources(iid); sourceErr == nil && inherited != nil && inherited.Inherited {
			writeErr(w, http.StatusConflict, "Inherited intents are read-only and cannot receive Worker messages")
			return
		}
		writeErr(w, http.StatusNotFound, "intent not found")
		return
	}
	if node.Kind != db.KindIntent {
		writeErr(w, http.StatusConflict, "node is not an intent")
		return
	}
	if node.State != "paused" {
		writeErr(w, http.StatusConflict, "Only a paused Worker accepts messages; pause it first")
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, message)
	if !ok {
		return
	}

	// runDetachedIntent transitions paused->running, emits the user turn and starts a
	// dedicated run. Root the run at s.ctx so a disconnected browser cannot strand it
	// while task pause/delete/shutdown still stop it.
	// Persist first: if the process dies before the run claims the intent, the
	// queued message is replayed after restart instead of being lost.
	if err := t.Store.QueueIntentMessage(iid, db.IntentMessage{
		RequestID: requestID, Message: message, AgentMessage: agentMessage,
		QueuedAt: time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not persist the Worker message: "+err.Error())
		return
	}
	if err := s.engine.runDetachedIntent(s.ctx, t, iid, requestID, message, agentMessage); err != nil {
		// The message row stays queued: say so instead of implying it was
		// consumed or refused outright.
		const saved = "; the message is saved and will be delivered on the intent's next run"
		switch {
		case errors.Is(err, db.ErrIntentStateConflict):
			writeErr(w, http.StatusConflict, err.Error()+saved)
		default:
			writeErr(w, http.StatusInternalServerError, err.Error()+saved)
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":         iid,
		"state":      "running",
		"accepted":   true,
		"request_id": requestID,
	})
}

// mergePendingIntoRun folds the taken operator-message queue into a run's next
// input, in queue order: each entry contributes its server-resolved agent text
// (or the raw text when it has none), and the latest request id identifies the
// run. The caller's message stays only when the queue is empty. When several
// messages were queued, every earlier request id also gets its transcript
// marker in the input (the worker writes the marker for the latest id itself),
// so a later retry of any one of them is recognised as already delivered.
func mergePendingIntoRun(pending []db.IntentMessage, requestID, message string) (string, string) {
	var parts []string
	var ids []string
	seen := map[string]bool{}
	for _, m := range pending {
		if s := strings.TrimSpace(m.AgentMessage); s != "" {
			parts = append(parts, s)
		} else if s := strings.TrimSpace(m.Message); s != "" {
			parts = append(parts, s)
		}
		if id := strings.TrimSpace(m.RequestID); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
			requestID = id
		}
	}
	if len(parts) == 0 {
		return requestID, message
	}
	joined := strings.Join(parts, "\n\n")
	if len(ids) > 1 {
		markers := make([]string, 0, len(ids))
		for _, id := range ids {
			markers = append(markers, "<!-- ARTEX_WORKER_CHAT:"+id+" -->")
		}
		joined = strings.Join(markers, "\n") + "\n\n" + joined
		// Identify the batch by its whole member set, not by its last id: a
		// retried (already recorded) last id would otherwise make the Worker
		// suppress the fresh instructions merged before it. The same batch
		// retried keeps the same marker, so re-injection stays deduplicated.
		sum := sha256.Sum256([]byte(strings.Join(ids, "\x00")))
		requestID = "batch-" + hex.EncodeToString(sum[:8])
	}
	return requestID, joined
}

// mergeQueuedIntentMessages folds every queued operator message into the run's
// next input, in queue order. The latest request id identifies the run.
func mergeQueuedIntentMessages(pending []db.IntentMessage, requestID, message, agentMessage string) (string, string, string) {
	var msgs, agentMsgs []string
	for _, m := range pending {
		if m := strings.TrimSpace(m.Message); m != "" {
			msgs = append(msgs, m)
		}
		if m := strings.TrimSpace(m.AgentMessage); m != "" {
			agentMsgs = append(agentMsgs, m)
		}
		if m.RequestID != "" {
			requestID = m.RequestID
		}
	}
	if len(msgs) > 0 {
		message = strings.Join(msgs, "\n\n")
	}
	if len(agentMsgs) > 0 {
		agentMessage = strings.Join(agentMsgs, "\n\n")
	}
	return message, agentMessage, requestID
}

// replayQueuedIntentMessages re-delivers operator messages that were queued for
// intents before a restart or admission. It is called only for tasks that are
// running again (a paused or queued task keeps its messages until the operator
// acts). A paused intent is continued through the message path; an open one is
// left to the next pool claim, which folds its messages into the run. A run that
// cannot start leaves the queue untouched, so the message is retried later
// rather than lost.
func (s *Server) replayQueuedIntentMessages(t *Task) {
	if s == nil || s.engine == nil || t == nil || t.Store == nil {
		return
	}
	// Query the intents that actually have queued messages: paging the newest
	// paused intents would miss an older one whose queue is still pending.
	ids, err := t.Store.IntentsWithPendingMessages()
	if err != nil {
		log.Printf("[messages] task %s: could not list intents with queued messages: %v", t.ID, err)
		return
	}
	for _, id := range ids {
		msgs, err := t.Store.PendingIntentMessages(id)
		if err != nil || len(msgs) == 0 {
			continue
		}
		node, err := t.Store.GetNode(id)
		if err != nil || node == nil {
			continue
		}
		if node.State == "open" {
			// A claim recovered from an expired running lease: the next pool
			// claim delivers the messages through ExecuteWithMessage.
			t.Notify()
			continue
		}
		if node.State != "paused" {
			continue
		}
		if err := s.engine.runDetachedIntent(s.ctx, t, id, msgs[len(msgs)-1].RequestID, "", ""); err != nil {
			log.Printf("[messages] task %s intent #%d: queued operator message kept for later: %v", t.ID, id, err)
		}
	}
}
