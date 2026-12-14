// Main-agent chat session handlers (turns, cancel, status, fallback)
// Extracted verbatim from server.go during the onda 6 H5 god-file split.
// Byte-exact move; see ARCHITECTURE.md section 2 for the register.

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// mainSessions lists the task's main-agent conversation segments (newest-first) and
// the current one. The frontend renders these as switchable sessions under Main Agent.
func (s *Server) mainSessions(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq // newest-first
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "current": current})
}

// newMainSession starts a fresh main-agent conversation segment. Only the segment
// counter advances — the task's exploration graph, assets and goal are untouched, so
// the main agent continues over the same task with a clean transcript/context.
func (s *Server) newMainSession(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot create a new session")
		return
	}
	m, err := t.Store.NewMainSession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"seq": m.Seq, "created_at": rfc3339(m.CreatedAt), "current": m.Seq})
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, errTaskChatDeleting.Error())
		return
	}
	// Note: a paused task does not block main-agent conversations. The main-agent orchestration session is independent of the
	// planner/worker pause; chat continues while paused (pausing only aborts the turn in flight — see control()).
	var req struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"` // files uploaded via method 1 (paths relative to the task work dir)
		Seg         *int             `json:"seg,omitempty"`         // target main-session segment; omitted = newest segment
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, req.Message)
	if !ok {
		return
	}
	mode, reply, err := s.startTaskChat(t, taskChatTurn{Message: req.Message, AgentMessage: agentMessage, Attachments: req.Attachments, Seg: req.Seg})
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if mode == "llm" {
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

// taskChatTurn is one human message to a task's main agent, from the web chat
// or from a chat bridge. Both write into the same main-agent conversation.
type taskChatTurn struct {
	Message      string           // the text shown in the transcript
	AgentMessage string           // the text the agent receives (with mention snapshots); "" = Message
	Attachments  []chatAttachment // files uploaded via method 1
	Seg          *int             // target main-session segment; nil = newest segment
	// Done, when set, is called once an LLM turn has ended and the task is
	// free for the next message, with the agent's final answer or the reason
	// the turn ended without one. Rule mode does not call it: startTaskChat
	// returns that reply directly.
	Done func(answer string, err error)
}

var (
	errTaskChatDeleting = errors.New("task is being deleted; cannot send a new message")
	errTaskChatBusy     = errors.New("the main agent is still processing the previous message, please wait")
)

// startTaskChat admits one turn for t's main agent. With an LLM it starts the
// turn in the background and returns mode "llm"; the steps and the answer
// stream to the web UI as activity, and turn.Done receives the answer. Without
// one it answers with the rule handler and returns mode "rule" and the reply.
// It fails with errTaskChatDeleting or errTaskChatBusy.
func (s *Server) startTaskChat(t *Task, turn taskChatTurn) (mode, reply string, err error) {
	agentMessage := turn.AgentMessage
	if agentMessage == "" {
		agentMessage = turn.Message
	}
	// Admission is serialized with deletion's chat cancellation. Mark every chat
	// turn busy before its first activity/file write, including rule-mode turns.
	// If deletion wins the race, the second barrier check rejects this request.
	s.chatMu.Lock()
	if s.engine.IsDeleting(t.ID) {
		s.chatMu.Unlock()
		return "", "", errTaskChatDeleting
	}
	if s.chatBusy[t.ID] {
		s.chatMu.Unlock()
		return "", "", errTaskChatBusy
	}
	ctx, cancel := context.WithCancelCause(s.ctx)
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: turn.Message})
	s.chatBusy[t.ID] = true
	s.chatCancel[t.ID] = cancel
	s.chatMu.Unlock()

	// The turn belongs to whichever main-agent segment the user is chatting in (any
	// segment is interactive, like the top-level chat conversations). Stamp every
	// mainagent row with it so this turn's transcript + activity land in that segment.
	// Missing seg (older clients) falls back to the newest segment.
	mainSeg := 0
	if turn.Seg != nil && *turn.Seg >= 0 {
		mainSeg = *turn.Seg
	} else {
		mainSeg, _ = t.Store.CurrentMainSeg()
	}
	segPtr := &mainSeg

	// Persist + broadcast the human turn so the main-agent orchestration session survives page
	// reloads and updates live: the conversation lives in the activity stream as
	// worker="mainagent" (the per-task activity table, replayed via SSE). With
	// attachments, the activity's Detail carries {text, attachments} so the transcript
	// renders attachment cards.
	humanTurn := userActivityWithAttachments("mainagent", turn.Message, turn.Attachments)
	humanTurn.MainSeg = segPtr
	s.engine.emitActivity(t, humanTurn)
	var ma *agent.MainAgent
	if s.taskRuntimeAvailable(t, "mainagent") {
		ma = s.agentsForTask(t).main
	}
	if ma != nil {
		// Run the agent on a per-turn cancellable ctx (NOT the request context): the turn can
		// take minutes (multi-tool loop), and binding it to the request lifecycle meant
		// a page reload / proxy timeout cancelled it mid-run ("context canceled"). The
		// steps + final answer stream back live via SSE (worker="mainagent"), so the
		// handler returns immediately and the browser never needs to hold the request.
		go func() {
			var answer string
			var turnErr error
			defer func() {
				s.finishTaskChat(t.ID, cancel)
				if turn.Done != nil {
					turn.Done(answer, turnErr)
				}
			}()
			// emit every step (thinking/tool_use/tool_result/text/result) so the main
			// agent session shows its work live, like worker/planner. The final answer
			// is the captured "result" step — no separate reply emit (would duplicate).
			emit := func(rec db.Activity) {
				rec.MainSeg = segPtr
				s.engine.emitActivity(t, rec)
			}
			maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
			resume := func() { s.reviveTask(t) } // an operator turn in the chat adds a goal → resumes the task like the console; the admission guards still refuse a settling or budget-exhausted task
			// Splice the list of [absolute paths] of uploaded attachments into the message sent to the agent; it uses them to open files via Read/Bash.
			// mainDir = the main agent's run directory (its CWD, tasks/<id>/main), the same call as chatUpload's target dir and the agent itself.
			mainDir := agent.EnsureRunDir(s.m.dir, maTaskID, 0)
			agentMsg := composeAgentMessage(agentMessage, turn.Attachments, mainDir)
			// Tag the turn for the target gate: the task, the "mainagent" lane and the approval scope.
			gctx := intercept.WithTaskContext(ctx, t.ID, "mainagent", func(a db.Activity) {
				a.Worker = "mainagent"
				emit(a)
			})
			gctx = intercept.WithTargetScope(gctx, t.targetScope(intercept.DefaultTargetWaitBound))
			gctx = s.engine.withTaskSandbox(gctx, t.ID)
			s.engine.BeginLLMCall(t.ID)
			out, err := ma.Chat(gctx, maTaskID, mainSeg, s.m.Assets(), t.Store, t.Goal, agentMsg, t.TargetGuard.Hooks(), emit, t.Notify, resume, t.NotifyGoal, t.NotifyHint)
			s.engine.EndLLMCall(t.ID)
			answer = out
			if err != nil {
				turnErr = err
				if ctx.Err() == nil {
					s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "(main agent error: " + err.Error() + ")", MainSeg: segPtr})
				} else {
					// Stopped by the user, paused with the task, or the server
					// is shutting down: report why rather than the bare cancel.
					turnErr = context.Cause(ctx)
				}
			}
		}()
		return "llm", "", nil
	}
	reply = s.fallbackChat(t, turn.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: segPtr})
	s.finishTaskChat(t.ID, cancel)
	return "rule", reply, nil
}

func (s *Server) cancelTaskChat(taskID string, cause error) bool {
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	if cancel != nil {
		cancel(cause)
	}
	s.chatMu.Unlock()
	return cancel != nil
}

func (s *Server) finishTaskChat(taskID string, cancel context.CancelCauseFunc) {
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, taskID)
	delete(s.chatCancel, taskID)
	s.chatMu.Unlock()
	if s.m != nil {
		if t, ok := s.m.Task(taskID); ok && isTerminalStatus(t.lifecycleSnapshot().Status) {
			s.releaseFinishedTaskSandbox(taskID)
		}
	}
}

// taskChatStatus reports the authoritative state of the task's main-agent turn.
// Activity timestamps are not a reliable proxy because a tool or LLM call may run
// for minutes without emitting an intermediate frame.
func (s *Server) taskChatStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.chatMu.Lock()
	running := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"running": running})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn; planner/workers are
// unaffected and continue running. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser) {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// fallbackChat is the no-LLM human-steering handler: simple commands + situation summary.
func (s *Server) fallbackChat(t *Task, msg string) string {
	m := strings.TrimSpace(msg)
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(m, "intent") || strings.HasPrefix(lower, "intent"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "intent"), "intent"))
		_, _ = t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, "human")
		return "Injected one high-priority intent: " + text
	case strings.HasPrefix(m, "hint") || strings.HasPrefix(lower, "hint"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "hint"), "hint"))
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil)
		return "Hint recorded; the planner will read it next time: " + text
	default:
		assetCounts, _ := s.m.Assets().CountsByType()
		assets := 0
		for _, c := range assetCounts {
			assets += c
		}
		fnd, _ := t.Store.ListAllByKind(db.KindFinding, 1000)
		fr, _ := t.Store.Frontier(1000)
		return fmt.Sprintf("(rule mode, no LLM configured) Current situation: assets %d, open intents %d, confirmed findings %d.\nAvailable commands: \"intent ...\" injects an intent, \"hint ...\" leaves the planner a hint.", assets, len(fr), len(fnd))
	}
}
