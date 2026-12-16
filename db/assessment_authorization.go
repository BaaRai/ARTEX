package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AssessmentAuthorization is the operator-declared permission envelope for a
// task's testing (spec P0.1). The authorized scope *domains* live in task_scope;
// this record adds the testing window, the permitted/prohibited activity classes,
// and a traffic envelope. A task with no row is unrestricted by this feature, so
// existing tasks keep their current behaviour.
type AssessmentAuthorization struct {
	TaskID                int64      `json:"task_id"`
	WindowStart           *time.Time `json:"window_start,omitempty"`
	WindowEnd             *time.Time `json:"window_end,omitempty"`
	PermittedActivities   []string   `json:"permitted_activities"`
	ProhibitedActivities  []string   `json:"prohibited_activities"`
	// MaxRequestsPerMinute / MaxConcurrency: the declared traffic envelope. These
	// are NOT yet enforced at any traffic boundary, so to avoid advertising a
	// guarantee the system does not keep (spec: no fake/placeholder guarantees),
	// Validate rejects a nonzero value. Zero means unset. When per-task traffic
	// enforcement lands in the egress governor, these open up again.
	MaxRequestsPerMinute  int        `json:"max_requests_per_minute"`
	MaxConcurrency        int        `json:"max_concurrency"`
	AuthorizedBy          string     `json:"authorized_by"`
	Note                  string     `json:"note"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

// Activity classes, ordered from least to most invasive. Every tool call maps to
// exactly one class (ActivityClassFor); enforcement compares that class against
// the authorization's permitted/prohibited lists.
const (
	// ActivityPassive: observation and configuration reading only (headers, TLS,
	// DNS, passive fingerprinting). No request that changes target state.
	ActivityPassive = "passive_discovery"
	// ActivityActive: reviewed, non-exploitative active checks (crawling, header
	// probing, non-mutating scanner templates).
	ActivityActive = "active_noninvasive"
	// ActivityAuth: testing that exercises authentication/session behaviour with
	// dedicated test accounts (logout, session expiry).
	ActivityAuth = "authenticated_testing"
	// ActivityIntrusive: exploit-capable or state-changing verification (SQLMap,
	// active ZAP, fuzzing). Operator-gated; never auto-chained.
	ActivityIntrusive = "intrusive_verification"
)

var validActivityClasses = map[string]bool{
	ActivityPassive:   true,
	ActivityActive:    true,
	ActivityAuth:      true,
	ActivityIntrusive: true,
}

// ValidActivityClass reports whether c is a known activity class.
func ValidActivityClass(c string) bool { return validActivityClasses[c] }

// ErrAuthorizationNotFound is returned by GetAssessmentAuthorization when the
// task has no authorization record (the common, unrestricted case).
var ErrAuthorizationNotFound = errors.New("assessment authorization not found")

// WindowActive reports whether now falls inside the testing window. An unset
// (nil) bound is open-ended on that side; both nil means always active.
func (a *AssessmentAuthorization) WindowActive(now time.Time) bool {
	if a == nil {
		return true
	}
	if a.WindowStart != nil && now.Before(*a.WindowStart) {
		return false
	}
	if a.WindowEnd != nil && now.After(*a.WindowEnd) {
		return false
	}
	return true
}

// ActivityPermitted reports whether an activity of the given class is allowed by
// this authorization, with a human-readable reason when it is not. Rules:
//   - a prohibited class is always denied (prohibited wins);
//   - when PermittedActivities is non-empty, only listed classes are allowed;
//   - when PermittedActivities is empty, any non-prohibited class is allowed.
//
// A nil authorization permits everything (no record = unrestricted).
func (a *AssessmentAuthorization) ActivityPermitted(class string) (bool, string) {
	if a == nil {
		return true, ""
	}
	for _, p := range a.ProhibitedActivities {
		if strings.EqualFold(p, class) {
			return false, fmt.Sprintf("activity %q is in the authorization's prohibited list", class)
		}
	}
	if len(a.PermittedActivities) == 0 {
		return true, ""
	}
	for _, p := range a.PermittedActivities {
		if strings.EqualFold(p, class) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("activity %q is not in the authorization's permitted list", class)
}

// ActivityClassFor maps a tool call to its activity class using the tool name
// and the deterministic risk level ("low"|"medium"|"high" from ScoreRisk in the
// intercept package). Intrusive/exploit tools and high-risk calls are classed
// intrusive; authentication-oriented tools are classed authenticated_testing;
// medium risk is active_noninvasive; everything else is passive. The mapping is
// intentionally conservative: when unsure, it picks the MORE invasive class so a
// prohibited-activity gate fails safe.
func ActivityClassFor(tool, riskLevel string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	switch {
	case containsAny(t, "sqlmap", "dalfox", "ffuf", "nuclei_intrusive", "metasploit", "exploit", "zap_active", "nettacker", "fuzz"):
		return ActivityIntrusive
	case containsAny(t, "login", "auth", "session", "logout", "credential"):
		return ActivityAuth
	}
	switch strings.ToLower(riskLevel) {
	case "high":
		return ActivityIntrusive
	case "medium":
		return ActivityActive
	default:
		return ActivityPassive
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// intrusiveCommandBinaries are tool binaries that make a shell command intrusive
// no matter which wrapper tool runs it, so `Bash`/`shell_open` running `sqlmap`
// is classed the same as a direct sqlmap call. This mirrors the operator-only
// intrusive set in the tool registry; non-destructive scanners (nuclei, httpx,
// nmap) are deliberately excluded.
var intrusiveCommandBinaries = map[string]bool{
	"sqlmap": true, "dalfox": true, "ffuf": true, "wfuzz": true, "feroxbuster": true,
	"gobuster": true, "metasploit": true, "msfconsole": true, "msfvenom": true,
	"hydra": true, "medusa": true, "patator": true, "commix": true, "xsstrike": true,
	"sqlninja": true, "wpscan": true,
}

// ActivityClassForCommandText returns ActivityIntrusive when a shell command's
// tokens name an intrusive binary (by whole token or its path basename), and ""
// otherwise. Classification is by effective command text so an intrusive tool
// invoked through a shell cannot evade the activity gate by riding a benign
// wrapper tool name. It errs toward intrusive, matching ActivityClassFor's
// fail-safe stance.
func ActivityClassForCommandText(cmd string) string {
	tokens := strings.FieldsFunc(strings.ToLower(cmd), func(r rune) bool {
		return !(r == '/' || r == '.' || r == '-' || r == '_' ||
			(r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	for _, tok := range tokens {
		if i := strings.LastIndexByte(tok, '/'); i >= 0 {
			tok = tok[i+1:]
		}
		if intrusiveCommandBinaries[tok] {
			return ActivityIntrusive
		}
	}
	return ""
}

// normalizeActivityList validates and de-duplicates an activity-class list.
func normalizeActivityList(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, c := range in {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		if !ValidActivityClass(c) {
			return nil, fmt.Errorf("unknown activity class %q", c)
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out, nil
}

// Validate checks the record for internal consistency before it is stored.
func (a *AssessmentAuthorization) Validate() error {
	if a == nil {
		return errors.New("nil authorization")
	}
	if a.WindowStart != nil && a.WindowEnd != nil && a.WindowEnd.Before(*a.WindowStart) {
		return errors.New("window_end is before window_start")
	}
	if a.MaxRequestsPerMinute < 0 || a.MaxConcurrency < 0 {
		return errors.New("traffic limits must be >= 0")
	}
	// Per-task traffic limits are not yet enforced anywhere, so accepting a
	// nonzero value here would store an envelope the system silently ignores.
	// Reject it rather than imply a limit that does not hold; zero stays unset.
	if a.MaxRequestsPerMinute > 0 || a.MaxConcurrency > 0 {
		return errors.New("per-task traffic limits (max_requests_per_minute, max_concurrency) are not yet enforced and cannot be set; leave them at 0")
	}
	var err error
	if a.PermittedActivities, err = normalizeActivityList(a.PermittedActivities); err != nil {
		return err
	}
	if a.ProhibitedActivities, err = normalizeActivityList(a.ProhibitedActivities); err != nil {
		return err
	}
	return nil
}

// GetAssessmentAuthorization returns the task's authorization record, or
// ErrAuthorizationNotFound when none exists.
func (d *DB) GetAssessmentAuthorization(taskID int64) (*AssessmentAuthorization, error) {
	a := &AssessmentAuthorization{TaskID: taskID}
	var permitted, prohibited string
	err := d.QueryRow(`
        SELECT window_start, window_end, permitted_activities::text, prohibited_activities::text,
               max_requests_per_minute, max_concurrency, authorized_by, note, created_at, updated_at
          FROM assessment_authorization WHERE task_id=$1`, taskID).
		Scan(&a.WindowStart, &a.WindowEnd, &permitted, &prohibited,
			&a.MaxRequestsPerMinute, &a.MaxConcurrency, &a.AuthorizedBy, &a.Note, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAuthorizationNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(permitted), &a.PermittedActivities)
	_ = json.Unmarshal([]byte(prohibited), &a.ProhibitedActivities)
	if a.PermittedActivities == nil {
		a.PermittedActivities = []string{}
	}
	if a.ProhibitedActivities == nil {
		a.ProhibitedActivities = []string{}
	}
	return a, nil
}

// SetAssessmentAuthorization creates or replaces a task's authorization record.
// It validates the record (normalizing the activity lists) before writing.
func (d *DB) SetAssessmentAuthorization(a *AssessmentAuthorization) error {
	if a == nil || a.TaskID == 0 {
		return errors.New("authorization requires a task id")
	}
	if err := a.Validate(); err != nil {
		return err
	}
	permitted, _ := json.Marshal(a.PermittedActivities)
	prohibited, _ := json.Marshal(a.ProhibitedActivities)
	_, err := d.Exec(`
        INSERT INTO assessment_authorization
            (task_id, window_start, window_end, permitted_activities, prohibited_activities,
             max_requests_per_minute, max_concurrency, authorized_by, note)
        VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8,$9)
        ON CONFLICT (task_id) DO UPDATE SET
            window_start=EXCLUDED.window_start,
            window_end=EXCLUDED.window_end,
            permitted_activities=EXCLUDED.permitted_activities,
            prohibited_activities=EXCLUDED.prohibited_activities,
            max_requests_per_minute=EXCLUDED.max_requests_per_minute,
            max_concurrency=EXCLUDED.max_concurrency,
            authorized_by=EXCLUDED.authorized_by,
            note=EXCLUDED.note`,
		a.TaskID, a.WindowStart, a.WindowEnd, string(permitted), string(prohibited),
		a.MaxRequestsPerMinute, a.MaxConcurrency, a.AuthorizedBy, a.Note)
	return err
}

// DeleteAssessmentAuthorization removes a task's authorization record (making the
// task unrestricted by this feature again). Missing is not an error.
func (d *DB) DeleteAssessmentAuthorization(taskID int64) error {
	_, err := d.Exec(`DELETE FROM assessment_authorization WHERE task_id=$1`, taskID)
	return err
}
