package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Stall escalation: when the last finished intents of a task gave no verified fact or
// capability and no finding, the next worker runs on a second LLM profile. This is not
// the advance of the task's profile chain after failed calls (llmFailStreakThreshold):
// the chain does not move, and nothing is stored, so the first intent that brings a
// result also brings the normal profile back.
const (
	EscalationLLMProfileEnv  = "ARTEX_ESCALATION_LLM_PROFILE"  // profile id, else exact name; empty or 0 = off
	EscalationAfterStallsEnv = "ARTEX_ESCALATION_AFTER_STALLS" // 1 to 20

	defaultEscalationAfterStalls = 2
	maxEscalationAfterStalls     = 20

	// defaultTurnMaxTokens is the output cap Norma sends for a turn when the session
	// sets none.
	defaultTurnMaxTokens = 32768
)

func escalationAfterStalls() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(EscalationAfterStallsEnv)))
	if err != nil || n < 1 || n > maxEscalationAfterStalls {
		return defaultEscalationAfterStalls
	}
	return n
}

// stallEscalation is the escalation of one worker run. It travels in the run's context,
// so only the calls of that run see it.
type stallEscalation struct {
	s         *Server
	task      *Task
	intentID  int64
	profileID int64
	normalID  int64 // what the run falls back to, 0 = environment configuration
	// Output caps of a turn: the one the session sends and the profile's own.
	sessionCap, ownCap int
	off                atomic.Bool
}

type stallEscalationKey struct{}

// stallEscalationFrom returns the escalation of the run, nil when it has none or fell
// back already.
func stallEscalationFrom(ctx context.Context) *stallEscalation {
	esc, _ := ctx.Value(stallEscalationKey{}).(*stallEscalation)
	if esc == nil || esc.off.Load() {
		return nil
	}
	return esc
}

// withStallEscalation puts the worker run of intent on the escalation profile when the
// task has one and its last intents led nowhere. In every other case it returns ctx.
func (s *Server) withStallEscalation(ctx context.Context, t *Task, intent *db.Node) context.Context {
	opts, err := t.Store.LaunchOptions(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) { // a task of an old release has no origin node
		log.Printf("[stall-escalation] task %s: cannot read the launch options: %v", t.ID, err)
		return ctx
	}
	setting := strings.TrimSpace(os.Getenv(EscalationLLMProfileEnv))
	if opts.EscalationLLMProfileID != nil {
		setting = strconv.FormatInt(*opts.EscalationLLMProfileID, 10)
	}
	if setting == "" || setting == "0" {
		return ctx
	}
	stalls, err := t.Store.StalledIntents(ctx, intent.ID)
	if err != nil {
		log.Printf("[stall-escalation] task %s: cannot count the intents without result: %v", t.ID, err)
		return ctx
	}
	threshold := escalationAfterStalls()
	if stalls < threshold {
		return ctx
	}
	runtime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker"}
	normal, err := runtime.currentFor(ctx)
	if err != nil {
		return ctx // the run fails on it as it does without escalation
	}
	esc := &stallEscalation{s: s, task: t, intentID: intent.ID, normalID: normal.sourceID}
	if esc.profileID, err = s.escalationProfileID(setting, opts.EscalationLLMProfileID == nil); err != nil {
		esc.stayNormal(err)
		return ctx
	}
	if esc.profileID == esc.normalID {
		return ctx
	}
	_, cfg, ok := s.providerForProfile(esc.profileID)
	if !ok {
		esc.stayNormal(errEscalationProfileUnusable)
		return ctx
	}
	if s.llmHealth.IsOpen(esc.profileID) {
		esc.stayNormal(errors.New("the escalation profile is cooling down after failed calls"))
		return ctx
	}
	esc.sessionCap, esc.ownCap = turnMaxTokens(runtime.maxTokens()), turnMaxTokens(cfg.MaxTokens)
	next, previous := s.llmAuditProfile(esc.profileID), s.llmAuditProfile(esc.normalID)
	reason := fmt.Sprintf("%d finished intents in a row without a verified fact, capability or finding (threshold %d)", stalls, threshold)
	esc.trace(fmt.Sprintf("stall escalation: intent #%d runs on %s instead of %s after %s",
		intent.ID, llmAuditProfileLabel(next), llmAuditProfileLabel(previous), reason), reason, previous, next)
	ctx = context.WithValue(ctx, stallEscalationKey{}, esc)
	return agent.WithSecondModel(ctx, func() (agent.SecondModel, bool) {
		return agent.SecondModel{Window: cfg.CompactionWindow(), NonStreaming: !cfg.Stream}, !esc.off.Load()
	})
}

var errEscalationProfileUnusable = errors.New("the escalation profile is missing or cannot be used")

// escalationProfileID resolves the setting to a stored profile. byName also accepts an
// exact profile name; an id wins over a name made of digits.
func (s *Server) escalationProfileID(setting string, byName bool) (int64, error) {
	if id, err := strconv.ParseInt(setting, 10, 64); err == nil {
		p, err := s.m.pg.ProfileByID(id)
		if err != nil {
			return 0, err
		}
		if p != nil {
			return id, nil
		}
	}
	if byName {
		profiles, err := s.m.pg.ListProfiles()
		if err != nil {
			return 0, err
		}
		for _, p := range profiles {
			if p.Name == setting {
				return p.ID, nil
			}
		}
	}
	return 0, fmt.Errorf("no LLM profile matches the escalation setting %q", setting)
}

func turnMaxTokens(configured int) int {
	if configured > 0 {
		return configured
	}
	return defaultTurnMaxTokens
}

// apply puts the escalation profile into sel. It returns false when the run stays on its
// normal profile. profileID stays 0: a failure here never moves the task's chain.
func (e *stallEscalation) apply(sel *taskLLMSelection) bool {
	if e == nil {
		return false
	}
	prov, cfg, ok := e.s.providerForProfile(e.profileID)
	if !ok {
		e.giveUp(errEscalationProfileUnusable)
		return false
	}
	sel.provider, sel.retry, sel.escalation = prov, cfg.Retry, e
	sel.sourceID, sel.healthProfileID = e.profileID, e.profileID
	return true
}

// request gives an escalated call the profile's own output cap. The session keeps the
// cap of the normal profile, which a call replayed after a fallback needs. A call with a
// smaller cap of its own, such as a compaction summary, keeps it.
func (e *stallEscalation) request(req llm.CompletionRequest) llm.CompletionRequest {
	if e != nil && (req.MaxTokens == e.sessionCap || req.MaxTokens > e.ownCap) {
		req.MaxTokens = e.ownCap
	}
	return req
}

// fallBack ends the escalation of the run after a failed call and reports whether it
// did. The caller may then replay the request on the normal profile, provided that
// nothing was delivered.
func (e *stallEscalation) fallBack(ctx context.Context, cause error) bool {
	if e == nil || ctx.Err() != nil {
		return false
	}
	e.giveUp(cause)
	return true
}

func (e *stallEscalation) giveUp(cause error) {
	if e.off.CompareAndSwap(false, true) {
		e.stayNormal(cause)
	}
}

// stayNormal records that the run uses its normal profile although escalation was due.
func (e *stallEscalation) stayNormal(cause error) {
	if e.s == nil {
		return
	}
	previous, next := e.s.llmAuditProfile(e.profileID), e.s.llmAuditProfile(e.normalID)
	e.trace(fmt.Sprintf("stall escalation: intent #%d uses its normal profile %s: %v",
		e.intentID, llmAuditProfileLabel(next), cause), cause.Error(), previous, next)
}

func (e *stallEscalation) trace(summary, reason string, previous, next *llmAuditProfile) {
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "stall_escalation", Reason: reason, Previous: previous, Next: next,
	}})
	e.s.engine.emitActivity(e.task, db.Activity{NodeID: &e.intentID, Worker: "system", Kind: "llm_switch", Summary: summary, Detail: reason, Metadata: metadata})
	log.Printf("[stall-escalation] task %s: %s", e.task.ID, summary)
}
