package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	// DNSLogPollIntervalEnv configures the background OOB callback poll interval
	// (Go duration, e.g. "15s"). Set to "0" or "off" to disable all background
	// polling. Unset uses dnslogDefaultPollInterval.
	DNSLogPollIntervalEnv = "ARTEX_DNSLOG_POLL_INTERVAL"
	// DNSLogLateGraceEnv configures how long already-allocated handles continue
	// to be polled after their task becomes inactive. The default and maximum are
	// both the existing one-hour allocation TTL; allocation expiry always wins.
	// Set to "0" or "off" to retain active-only polling. Handles and RSA keys are
	// deliberately process-local, so this window cannot continue after restart.
	DNSLogLateGraceEnv = "ARTEX_DNSLOG_LATE_GRACE"
)

const (
	dnslogDefaultPollInterval = 15 * time.Second
	dnslogMinPollInterval     = 2 * time.Second
	dnslogPollTimeout         = 10 * time.Second
	dnslogRecordTimeout       = 10 * time.Second
	dnslogMaxOOBSnippet       = 512
	dnslogDefaultLateGrace    = dnslogSessionTTL
	dnslogMaxLateGrace        = dnslogSessionTTL
)

func dnslogPollInterval() (time.Duration, bool) {
	raw := strings.TrimSpace(os.Getenv(DNSLogPollIntervalEnv))
	if raw == "" {
		return dnslogDefaultPollInterval, true
	}
	switch strings.ToLower(raw) {
	case "0", "off", "false", "disabled":
		return 0, false
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return dnslogDefaultPollInterval, true
	}
	if d < dnslogMinPollInterval {
		return dnslogMinPollInterval, true
	}
	return d, true
}

func dnslogLateGrace() time.Duration {
	raw := strings.TrimSpace(os.Getenv(DNSLogLateGraceEnv))
	if raw == "" {
		return dnslogDefaultLateGrace
	}
	switch strings.ToLower(raw) {
	case "0", "off", "false", "disabled":
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return dnslogDefaultLateGrace
	}
	return min(d, dnslogMaxLateGrace)
}

// startDNSLogWatcher polls existing task DNSLog allocations in the background.
// Active-task hits retain their observed fact and immediate planner wakeup;
// inactive-task hits inside the bounded late grace window become review-only
// activities and never wake execution.
func (s *Server) startDNSLogWatcher() {
	interval, enabled := dnslogPollInterval()
	if !enabled || s == nil || s.ctx == nil {
		return
	}
	serviceCtx := s.ctx
	s.dnslogWG.Add(1)
	go func() {
		defer s.dnslogWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-serviceCtx.Done():
				return
			case <-ticker.C:
				s.pollDNSLogOnce(serviceCtx)
			}
		}
	}()
}

func (s *Server) dnslogTaskActive(t *Task) bool {
	if t == nil {
		return false
	}
	if s.m != nil {
		if cur, ok := s.m.Task(t.ID); !ok || cur != t {
			return false
		}
	}
	state := t.lifecycleSnapshot()
	if state.Paused || state.Queued || state.Status == "paused" || isTerminalStatus(state.Status) {
		return false
	}
	if s.engine != nil && (s.engine.IsPaused(t.ID) || s.engine.IsDeleting(t.ID)) {
		return false
	}
	return true
}

// dnslogTaskRecordable allows administrative evidence retention for an existing
// task without treating that permission as execution admission. Paused, queued,
// and terminal tasks are recordable until deletion or server shutdown.
func (s *Server) dnslogTaskRecordable(t *Task) bool {
	if t == nil {
		return false
	}
	if s.m != nil {
		if cur, ok := s.m.Task(t.ID); !ok || cur != t {
			return false
		}
	}
	return s.engine == nil || !s.engine.IsDeleting(t.ID)
}

func dnslogHandleMatchesTask(task *Task, handle dnslogSessionHandle) (int64, bool) {
	if task == nil || handle.Attr.TaskID <= 0 {
		return 0, false
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 || strconv.FormatInt(taskID, 10) != task.ID {
		return 0, false
	}
	if taskID != handle.Attr.TaskID || !dnslogTaskOwnerMatches(handle.Owner, taskID) {
		return 0, false
	}
	return taskID, true
}

// pollDNSLogOnce checks live task-owned DNSLog allocations. Active tasks are
// always eligible; paused/terminal tasks are eligible only inside the bounded
// late grace window and only for review recording, never planner wakeups.
func (s *Server) pollDNSLogOnce(ctx context.Context) int {
	if s == nil || s.m == nil || ctx == nil || ctx.Err() != nil {
		return 0
	}
	sessions := s.dnslogService.ActiveTaskSessions()
	if len(sessions) == 0 {
		return 0
	}
	type pollTarget struct {
		sess dnslogSessionHandle
		task *Task
	}
	grace := dnslogLateGrace()
	targets := make([]pollTarget, 0, len(sessions))
	for _, sess := range sessions {
		taskIDStr := strconv.FormatInt(sess.Attr.TaskID, 10)
		task, ok := s.m.Task(taskIDStr)
		if !ok || !s.dnslogTaskRecordable(task) {
			continue
		}
		if _, ok := dnslogHandleMatchesTask(task, sess); !ok {
			continue
		}
		if !s.dnslogService.TaskSessionPollEligible(sess.Owner, sess.ID, s.dnslogTaskActive(task), time.Now(), grace) {
			continue
		}
		targets = append(targets, pollTarget{sess: sess, task: task})
	}
	if len(targets) == 0 {
		return 0
	}
	readCfg := s.dnslogConfig
	if s.dnslogCfgFn != nil {
		readCfg = s.dnslogCfgFn
	}
	cfg, err := readCfg()
	if err != nil || !cfg.Enabled {
		return 0
	}
	woke := 0
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		if !s.dnslogTaskRecordable(target.task) {
			continue
		}
		if !s.dnslogService.TaskSessionPollEligible(target.sess.Owner, target.sess.ID, s.dnslogTaskActive(target.task), time.Now(), grace) {
			continue
		}
		pollCtx, cancel := context.WithTimeout(ctx, dnslogPollTimeout)
		handle, novel, err := s.dnslogService.PollBackground(pollCtx, target.sess.Owner, target.sess.ID, cfg)
		cancel()
		if err != nil || len(novel) == 0 {
			continue
		}
		committed, wake := s.recordDNSLogOOBHitsWithResult(ctx, target.task, handle, novel)
		if committed {
			s.dnslogService.AcknowledgeBackground(target.sess.Owner, target.sess.ID, novel)
		} else {
			s.dnslogService.RetryBackground(target.sess.Owner, target.sess.ID, novel)
		}
		if wake {
			woke++
		}
	}
	return woke
}

type dnslogParsedEvent struct {
	Protocol      string `json:"protocol"`
	UniqueID      string `json:"unique_id,omitempty"`
	FullID        string `json:"full_id,omitempty"`
	QType         string `json:"q_type,omitempty"`
	RemoteAddress string `json:"remote_address,omitempty"`
	Timestamp     string `json:"timestamp,omitempty"`
	RawRequest    string `json:"raw_request,omitempty"`
}

func stripNUL(s string) string {
	return strings.ReplaceAll(s, "\x00", "")
}

func parseDNSLogEvent(raw json.RawMessage) dnslogParsedEvent {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return dnslogParsedEvent{}
	}
	readStr := func(key string, limit int) string {
		var v string
		if json.Unmarshal(fields[key], &v) != nil {
			return ""
		}
		v = strings.TrimSpace(stripNUL(v))
		return truncateDNSLogUTF8(v, limit)
	}
	return dnslogParsedEvent{
		Protocol:      strings.ToLower(readStr("protocol", 32)),
		UniqueID:      readStr("unique-id", 128),
		FullID:        strings.ToLower(readStr("full-id", 256)),
		QType:         strings.ToUpper(readStr("q-type", 32)),
		RemoteAddress: readStr("remote-address", 128),
		Timestamp:     readStr("timestamp", 64),
		RawRequest:    readStr("raw-request", dnslogMaxOOBSnippet),
	}
}

func dnslogInteractionDedupeKey(raw json.RawMessage) string {
	ev := parseDNSLogEvent(raw)
	proto := ev.Protocol
	if proto == "" {
		proto = "unknown"
	}
	return proto + "|" + ev.RemoteAddress + "|" + ev.FullID + "|" + ev.UniqueID + "|" + ev.QType
}

// dnslogOOBActivityIdentity identifies the exact retained recording batch.
// PollBackground never mixes a retry with new provider events, so this identity
// remains stable even when the first database commit acknowledgement is lost.
func dnslogOOBActivityIdentity(handle dnslogSessionHandle, events []json.RawMessage) string {
	keys := make([]string, 0, len(events))
	for _, event := range events {
		keys = append(keys, dnslogInteractionDedupeKey(event))
	}
	raw, _ := json.Marshal(struct {
		AllocationID string
		Domain       string
		EventKeys    []string
	}{AllocationID: handle.ID, Domain: handle.Domain, EventKeys: keys})
	sum := sha256.Sum256(raw)
	return "dnslog-oob:v1:" + hex.EncodeToString(sum[:])
}

func formatDNSLogAttribution(handle dnslogSessionHandle) string {
	var parts []string
	parts = append(parts, "domain="+handle.Domain)
	if handle.Attr.IntentID > 0 {
		parts = append(parts, fmt.Sprintf("intent=#%d", handle.Attr.IntentID))
	}
	if handle.Attr.PayloadClass != "" {
		parts = append(parts, "class="+handle.Attr.PayloadClass)
	}
	if handle.Attr.Target != "" {
		parts = append(parts, "target="+truncateDNSLogUTF8(handle.Attr.Target, dnslogMaxAttrField))
	}
	if handle.Attr.Param != "" {
		parts = append(parts, "param="+handle.Attr.Param)
	}
	if handle.Attr.Note != "" {
		parts = append(parts, "note="+handle.Attr.Note)
	}
	return strings.Join(parts, " ")
}

func (s *Server) recordDNSLogOOBHits(ctx context.Context, task *Task, handle dnslogSessionHandle, events []json.RawMessage) bool {
	committed, _ := s.recordDNSLogOOBHitsWithResult(ctx, task, handle, events)
	return committed
}

// recordDNSLogOOBHitsWithResult reports durable recording and active wakeup
// separately. Late review commits return (true, false).
func (s *Server) recordDNSLogOOBHitsWithResult(ctx context.Context, task *Task, handle dnslogSessionHandle, events []json.RawMessage) (bool, bool) {
	if task == nil || len(events) == 0 || !s.dnslogTaskRecordable(task) {
		return false, false
	}
	taskID, ok := dnslogHandleMatchesTask(task, handle)
	if !ok || (ctx != nil && ctx.Err() != nil) {
		return false, false
	}
	if s.engine != nil {
		if !s.engine.beginTaskOperation(task.ID) {
			return false, false
		}
		defer s.engine.decInflight(task.ID)
	}
	// Callback retention is administrative persistence, not execution. Combine
	// caller/service cancellation with an independent DB lock/pool-wait deadline;
	// never consult or create an execCtx.
	base := context.Background()
	if s.ctx != nil && s.ctx.Err() == nil {
		base = s.ctx
	}
	opCtx, cancelOp := context.WithTimeout(base, dnslogRecordTimeout)
	defer cancelOp()
	if ctx != nil {
		stop := context.AfterFunc(ctx, cancelOp)
		defer stop()
	}
	if opCtx.Err() != nil || !s.dnslogTaskRecordable(task) {
		return false, false
	}
	parsed := make([]dnslogParsedEvent, 0, len(events))
	protos := make([]string, 0, len(events))
	seenProto := map[string]bool{}
	var evidenceLines []string
	for i, raw := range events {
		ev := parseDNSLogEvent(raw)
		parsed = append(parsed, ev)
		p := ev.Protocol
		if p == "" {
			p = "oob"
		}
		if !seenProto[p] {
			seenProto[p] = true
			protos = append(protos, p)
		}
		if i < 4 {
			line := fmt.Sprintf("dnslog_oob protocol=%s remote=%s unique_id=%s", p, ev.RemoteAddress, ev.UniqueID)
			if ev.FullID != "" && ev.FullID != ev.UniqueID {
				line += " full_id=" + ev.FullID
			}
			if ev.QType != "" {
				line += " qtype=" + ev.QType
			}
			if ev.Timestamp != "" {
				line += " ts=" + ev.Timestamp
			}
			evidenceLines = append(evidenceLines, line)
		}
	}

	attrText := formatDNSLogAttribution(handle)
	summary := stripNUL(fmt.Sprintf("OOB DNSLog callback (%s, %d hit(s)) on %s", strings.Join(protos, "/"), len(events), handle.Domain))
	if handle.Attr.PayloadClass != "" || handle.Attr.Target != "" {
		summary += " [" + stripNUL(attrText) + "]"
	}
	evidence := stripNUL(strings.Join(evidenceLines, "\n"))
	detail := summary + "\n" + evidence
	if firstReq := parsed[0].RawRequest; firstReq != "" {
		detail += "\nraw_request_preview: " + stripNUL(preview(firstReq, 240))
	}
	if handle.UnreadDropped > 0 || handle.NotifiedCapped {
		detail += fmt.Sprintf("\n[dnslog buffer/dedupe cap reached: unread_dropped=%d notified_capped=%v]", handle.UnreadDropped, handle.NotifiedCapped)
	}

	metadata, _ := json.Marshal(db.OOBCallbackActivityMetadata{
		Source:       db.OOBCallbackSourceTarget,
		OOBCallback:  true,
		TaskID:       taskID,
		AllocationID: handle.ID,
		IntentID:     handle.Attr.IntentID,
		Target:       handle.Attr.Target,
		PayloadClass: handle.Attr.PayloadClass,
	})
	act := db.Activity{
		Worker:    db.OOBCallbackToolDNSLog,
		Kind:      db.ActivityKindOOBCallback,
		Tool:      db.OOBCallbackToolDNSLog,
		ToolUseID: dnslogOOBActivityIdentity(handle, events),
		Summary:   summary,
		Detail:    detail,
		Metadata:  metadata,
	}
	if handle.Attr.IntentID > 0 {
		iid := handle.Attr.IntentID
		act.NodeID = &iid
	}

	if task.Store != nil {
		payload := map[string]any{
			"summary":       summary,
			"evidence":      evidence,
			"confidence":    "observed",
			"source":        "target_response",
			"allocation_id": handle.ID,
			"domain":        handle.Domain,
			"interactions":  parsed,
		}
		if handle.Attr.IntentID > 0 {
			payload["intent_id"] = handle.Attr.IntentID
		}
		if handle.Attr.Target != "" {
			payload["target"] = handle.Attr.Target
		}
		if handle.Attr.Param != "" {
			payload["param"] = handle.Attr.Param
		}
		if handle.Attr.PayloadClass != "" {
			payload["payload_class"] = handle.Attr.PayloadClass
		}
		if handle.Attr.Note != "" {
			payload["note"] = handle.Attr.Note
		}
		wake := false
		record := func(lateOnly bool) (bool, error) {
			commitFn := func(recorded db.Activity, factID int64, late bool, txCommit func() error) (bool, error) {
				if s.engine != nil {
					s.engine.deleteMu.RLock()
					defer s.engine.deleteMu.RUnlock()
					s.engine.execMu.Lock()
					defer s.engine.execMu.Unlock()
				}
				if opCtx.Err() != nil || !s.dnslogTaskRecordable(task) {
					return false, nil
				}
				if !late && !s.dnslogTaskActive(task) {
					return false, nil
				}
				if err := txCommit(); err != nil {
					return false, err
				}
				if late {
					// Publish the transaction's final activity directly: no unbounded
					// post-commit DB read while engine locks are held. Review evidence
					// never updates lastAct, triggers execution, or wakes a planner.
					if s.engine != nil && s.engine.bc != nil {
						s.engine.bc.Publish(task.ID, recorded)
					}
					return true, nil
				}

				if s.engine != nil {
					if s.engine.bc != nil {
						s.engine.bc.Publish(task.ID, recorded)
					}
					s.engine.touch(task.ID)
				}
				triggerDetail := detail
				if factID > 0 {
					triggerDetail = fmt.Sprintf("fact #%d: %s", factID, detail)
				}
				task.NotifyOOB(handle.Attr.IntentID, triggerDetail)
				wake = true
				return true, nil
			}
			_, _, committed, err := task.Store.RecordDNSLogOOBTx(opCtx, taskID, act, payload, handle.Attr.IntentID, lateOnly, commitFn)
			return committed, err
		}
		committed, err := record(false)
		if !committed && err == nil && opCtx.Err() == nil && !s.dnslogTaskActive(task) && s.dnslogTaskRecordable(task) {
			// The engine may pause before the database transition becomes visible.
			// Retry once in forced administrative review mode after the active
			// transaction rolled back, avoiding both loss and duplicate records.
			committed, err = record(true)
		}
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			log.Printf("[dnslog] task %s record OOB hit failed: %v", task.ID, err)
		}
		return committed, wake
	}

	if s.engine != nil {
		s.engine.deleteMu.RLock()
		defer s.engine.deleteMu.RUnlock()
		s.engine.execMu.Lock()
		defer s.engine.execMu.Unlock()
	}
	if opCtx.Err() != nil || !s.dnslogTaskRecordable(task) || !s.dnslogTaskActive(task) {
		// Without a Store there is no durable late-review record. In particular,
		// never fall back to waking a paused or terminal task.
		return false, false
	}
	task.NotifyOOB(handle.Attr.IntentID, detail)
	return true, true
}
