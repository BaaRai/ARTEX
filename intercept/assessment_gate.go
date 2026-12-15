package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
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
		if errors.Is(err, db.ErrAuthorizationNotFound) {
			return Decision{}, false // unrestricted
		}
		// A DB error must not wedge a running task; defer to the other gates.
		return Decision{}, false
	}
	risk := ScoreRisk(tool, json.RawMessage(input))
	class := db.ActivityClassFor(tool, risk.Level)
	if deny, msg := evaluateAuthorization(auth, class, assessmentNow()); deny {
		return Decision{Action: "deny", Message: msg, RuleName: "assessment_authorization"}, true
	}
	return Decision{}, false
}
