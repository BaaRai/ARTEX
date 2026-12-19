package intercept

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// assessmentNow is overridable in tests; production uses the wall clock.
var assessmentNow = time.Now

// evaluateAuthorization is the pure decision core of the assessment-authorization
// gate (spec P0.1). Given a loaded authorization, the activity class of a tool
// call, and the current time, it reports whether the call must be denied and why.
// A nil authorization never denies (a task with no record is unrestricted).
func evaluateAuthorization(auth *db.AssessmentAuthorization, class string, now time.Time) (deny bool, msg string) {
	if auth == nil {
		return false, ""
	}
	if !auth.WindowActive(now) {
		return true, "assessment authorization: outside the permitted testing window"
	}
	if ok, reason := auth.ActivityPermitted(class); !ok {
		return true, "assessment authorization: " + reason
	}
	return false, ""
}

// AuthorizationGate evaluates a task's assessment-authorization record against a
// tool call. It is additive to the existing scope/target gate: it only ever
// DENIES (outside the testing window, or a prohibited/unpermitted activity
// class) and never grants. It returns (Decision, true) when the call must be
// blocked, or (Decision{}, false) when this gate has no opinion — including when
// the task has no authorization record, so existing tasks are unaffected.
//
// The gate fails open only on infrastructure error (missing task id, DB error):
// those are logged by the caller's normal path and must not silently block a
// running assessment. A present-but-restrictive record always applies.
func (i *Interceptor) AuthorizationGate(ctx context.Context, tool string, input []byte) (Decision, bool) {
	if i == nil || i.db == nil {
		return Decision{}, false
	}
	taskIDStr, _ := taskInfoFromCtx(ctx)
	if taskIDStr == "" {
		return Decision{}, false
	}
	taskID, err := strconv.ParseInt(taskIDStr, 10, 64)
	if err != nil {
		return Decision{}, false
	}
	auth, err := i.db.GetAssessmentAuthorization(taskID)
	if err != nil {
		// Not found → unrestricted by this feature; a DB error must not wedge a
		// running task. Either way this gate has no opinion and defers to the
		// other gates.
		return Decision{}, false
	}
	now := assessmentNow()
	// Classify the outer call and — for an ExecuteExtraTool wrapper — the inner
	// call it dispatches, each by its own name and input. An allowed wrapper must
	// not be able to carry a prohibited inner tool past the gate, so every
	// resulting activity class is checked and the call is denied if ANY is
	// outside the window or prohibited/unpermitted.
	classes := activityClassesFor(tool, input)
	if inner, innerInput, ok := UnwrapExtraTool(tool, input); ok {
		classes = append(classes, activityClassesFor(inner, innerInput)...)
	}
	for _, class := range classes {
		if deny, msg := evaluateAuthorization(auth, class, now); deny {
			return Decision{Action: "deny", Message: msg, RuleName: "assessment_authorization"}, true
		}
	}
	return Decision{}, false
}

// activityClassesFor returns every activity class a single tool call should be
// checked against: its name/risk-based class, plus — for command-running shell
// tools — the class implied by the effective command text, so an intrusive
// binary invoked through Bash/shell_open/shell_send/Monitor is classed intrusive
// rather than inheriting the shell wrapper's benign name.
func activityClassesFor(tool string, input []byte) []string {
	risk := ScoreRisk(tool, json.RawMessage(input))
	out := []string{db.ActivityClassFor(tool, risk.Level)}
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "bash", "shell_open", "shell_send", "monitor":
		f := declaredFields(input)
		for _, cmd := range []string{f.Command, f.Text, f.Paste} {
			if cmd == "" {
				continue
			}
			if cls := db.ActivityClassForCommandText(cmd); cls != "" {
				out = append(out, cls)
			}
		}
	}
	return out
}
