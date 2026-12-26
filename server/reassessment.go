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
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "bad json: "+err.Error())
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
	prev, _ := as.LatestReassessmentPlan(taskID)
	plan := prev
	pending := prev != nil && !prev.RequestedAt.IsZero() && len(prev.Items) > 0 && prev.HintID == 0
	if !pending {
		var err error
		plan, err = as.RequestReassessment(taskID, req.Reason, req.Limit)
		if err != nil {
			if errors.Is(err, db.ErrReassessmentInvalid) {
				writeErr(w, 400, err.Error())
				return
			}
			log.Printf("[reassessment] request failed for task %d: %v", taskID, err)
			writeErr(w, 500, "reassessment request failed")
			return
		}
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
		delivered, err := as.DeliverReassessmentHint(taskID, hint, anchors, goalText)
		if err != nil {
			log.Printf("[reassessment] planner handoff failed for task %d: %v", taskID, err)
			writeErr(w, 500, "reassessment plan was saved, but the planner handoff could not be completed; retry the request")
			return
		}
		hadHint := prev != nil && prev.HintID > 0
		hadGoal := prev != nil && prev.GoalID > 0
		hintCreated := delivered.HintID > 0 && !hadHint
		goalCreated := delivered.GoalID > 0 && !hadGoal
		if hintCreated {
			t.NotifyHint("human", []string{hint})
		}
		if goalCreated && goalText != "" {
			t.NotifyGoal([]string{goalText})
		}
		plan = delivered
		if hintCreated || goalCreated || delivered.Reopened > 0 {
			s.resetTaskFrontierGate(t.ID)
		}
		if pending || hintCreated || goalCreated {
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

// reassessmentHint renders the bounded planner-facing request. All target text
// is normalized by the DB planner; this function only formats and caps lengths.
func reassessmentHint(plan *db.ReassessmentPlan) string {
	if plan == nil || len(plan.Items) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "REASSESSMENT REQUESTED (reason=%s, mode=%s, at=%s): re-check the target, newly recognized assets, and priority endpoints below with fresh evidence. Earlier clean results for these targets are stale until rechecked. Dispatch bounded intents using the listed asset ids, stay within task scope and all guards, and record fresh outcomes through record_coverage / facts / findings. Do not repeat items already re-tested after the request time.",
		plan.Reason, plan.Mode, plan.RequestedAt.UTC().Format("2006-01-02T15:04:05Z"))
	for i, item := range plan.Items {
		label := truncateHintText(item.Surface, 220)
		b.WriteString("\n")
		fmt.Fprintf(&b, "%d. ", i+1)
		if item.AssetID > 0 {
			fmt.Fprintf(&b, "[asset #%d] ", item.AssetID)
		}
		b.WriteString(label)
		var details []string
		if item.Type != "" {
			details = append(details, "type="+item.Type)
		}
		if item.RiskArea != "" {
			details = append(details, "risk_area="+item.RiskArea)
		}
		if item.Actor != "" {
			details = append(details, "actor="+item.Actor)
		}
		if item.Vector != "" {
			details = append(details, "vector="+item.Vector)
		}
		if item.Action == db.ReassessmentReopenCell {
			details = append(details, "reopened coverage cell")
		} else {
			details = append(details, "target endpoint")
		}
		if item.Reason != "" {
			details = append(details, "reason="+item.Reason)
		}
		if item.PreviousState != "" {
			details = append(details, "previous_state="+item.PreviousState)
		}
		if len(details) > 0 {
			b.WriteString(" (")
			b.WriteString(strings.Join(details, "; "))
			b.WriteString(")")
		}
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
