package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

type taskReassessmentRequest struct {
	Reason string `json:"reason,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// taskReassessment returns the last reassessment plan requested for a task.
func (s *Server) taskReassessment(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	plan, err := as.LatestReassessmentPlan(taskID)
	if err != nil {
		log.Printf("[reassessment] plan read failed for task %d: %v", taskID, err)
		writeErr(w, 500, "reassessment plan query failed")
		return
	}
	writeJSON(w, 200, plan)
}

// requestTaskReassessment builds a bounded reassessment plan, reopens matching
// completed coverage cells, records a human hint for the planner, and wakes the
// task so the targets are dispatched through the normal scope/guard pipeline.
func (s *Server) requestTaskReassessment(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	var req taskReassessmentRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	// Only one JSON value is a request. Reject trailing non-whitespace tokens
	// before any task operation or plan write; an empty body stays valid.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			writeErr(w, 400, "bad json: multiple JSON values")
		} else {
			writeErr(w, 400, "bad json: "+err.Error())
		}
		return
	}
	if req.Limit < 0 || req.Limit > db.MaxReassessmentLimit {
		writeErr(w, 400, fmt.Sprintf("limit must be between 1 and %d", db.MaxReassessmentLimit))
		return
	}
	if utf8.RuneCountInString(strings.TrimSpace(req.Reason)) > db.MaxReassessmentReason {
		writeErr(w, 400, fmt.Sprintf("reason too long (max %d characters)", db.MaxReassessmentReason))
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot request reassessment")
		return
	}
	defer s.engine.decInflight(t.ID)
	if err := s.checkSandboxCleanup(t.ID); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	plan, err := as.RequestReassessment(taskID, req.Reason, req.Limit)
	if err != nil {
		if errors.Is(err, db.ErrReassessmentInvalid) {
			writeErr(w, 400, err.Error())
			return
		}
		log.Printf("[reassessment] request failed for task %d: %v", taskID, err)
		writeErr(w, 500, "reassessment request failed")
		return
	}
	if plan != nil && len(plan.Items) > 0 {
		hint := reassessmentHint(plan)
		anchors := make([]int64, 0, len(plan.Items))
		seen := map[int64]bool{}
		for _, item := range plan.Items {
			if item.AssetID > 0 && !seen[item.AssetID] {
				seen[item.AssetID] = true
				anchors = append(anchors, item.AssetID)
			}
		}
		goalText := ""
		if plan.Mode == db.TaskModeGoal {
			goalText = reassessmentGoalText(plan)
		}
		delivered, hintCreated, goalCreated, err := as.DeliverReassessmentHint(taskID, hint, anchors, goalText, plan.RequestedAt)
		if err != nil {
			log.Printf("[reassessment] planner handoff failed for task %d: %v", taskID, err)
			writeErr(w, 500, "reassessment plan was saved, but the planner handoff could not be completed; retry the request")
			return
		}
		if hintCreated {
			t.NotifyHint(db.ReassessmentHintOrigin, []string{hint})
		}
		if goalCreated && goalText != "" {
			t.NotifyGoal([]string{goalText})
		}
		plan = delivered
		if hintCreated || goalCreated || delivered.Reopened > 0 {
			s.resetTaskFrontierGate(t.ID)
		}
		if hintCreated || goalCreated || delivered.Reopened > 0 {
			s.reviveTask(t)
		}
	}
	writeJSON(w, 200, plan)
}

func reassessmentGoalText(plan *db.ReassessmentPlan) string {
	if plan == nil || len(plan.Items) == 0 {
		return ""
	}
	return fmt.Sprintf("Reassess the target's newly recognized assets and priority endpoints from the reassessment request at %s; re-check the %d selected target(s) with fresh evidence.",
		plan.RequestedAt.UTC().Format("2006-01-02T15:04:05Z"), len(plan.Items))
}

const maxReassessmentHintRunes = 19000

// reassessmentHint renders the bounded planner-facing request. Every field is
// capped and the whole output stays below the delivery limit, so even a saved
// plan at the maximum item count remains deliverable on retry.
func reassessmentHint(plan *db.ReassessmentPlan) string {
	if plan == nil || len(plan.Items) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "REASSESSMENT REQUESTED (reason=%s, mode=%s, at=%s): re-check the target, newly recognized assets, and priority endpoints below with fresh evidence. Earlier clean results for these targets are stale until rechecked. Dispatch bounded intents using the listed asset ids, stay within task scope and all guards, and record fresh outcomes through record_coverage / facts / findings. Do not repeat items already re-tested after the request time.",
		truncateHintText(plan.Reason, 160), truncateHintText(plan.Mode, 32), plan.RequestedAt.UTC().Format("2006-01-02T15:04:05Z"))
	omitted := 0
	for i, item := range plan.Items {
		label := truncateHintText(item.Surface, 220)
		var details []string
		if item.Type != "" {
			details = append(details, "type="+truncateHintText(item.Type, 32))
		}
		if item.RiskArea != "" {
			details = append(details, "risk_area="+truncateHintText(item.RiskArea, 64))
		}
		if item.Actor != "" {
			details = append(details, "actor="+truncateHintText(item.Actor, 128))
		}
		if item.Vector != "" {
			details = append(details, "vector="+truncateHintText(item.Vector, 64))
		}
		if item.Action == db.ReassessmentReopenCell {
			details = append(details, "reopened coverage cell")
		} else {
			details = append(details, "target endpoint")
		}
		if item.Reason != "" {
			details = append(details, "reason="+truncateHintText(item.Reason, 160))
		}
		if item.PreviousState != "" {
			details = append(details, "previous_state="+truncateHintText(item.PreviousState, 32))
		}
		var line strings.Builder
		line.WriteString("\n")
		fmt.Fprintf(&line, "%d. ", i+1)
		if item.AssetID > 0 {
			fmt.Fprintf(&line, "[asset #%d] ", item.AssetID)
		}
		line.WriteString(label)
		if len(details) > 0 {
			line.WriteString(" (")
			line.WriteString(strings.Join(details, "; "))
			line.WriteString(")")
		}
		if utf8.RuneCountInString(b.String())+utf8.RuneCountInString(line.String()) > maxReassessmentHintRunes {
			omitted = len(plan.Items) - i
			break
		}
		b.WriteString(line.String())
	}
	if omitted > 0 {
		fmt.Fprintf(&b, "\n[%d remaining reassessment item(s) omitted to fit the planner hint budget]", omitted)
	}
	return b.String()
}

func truncateHintText(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max-1]) + "…"
}
