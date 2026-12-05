// Task assessment guidance (onda 5.3 / F9): operator-provided, binding context
// for one task — risk areas, do-not-touch lists, known credentials, prior
// findings and API specs. Stored one-row-per-task in task_assessments
// (migration 0031) and rendered into the planner prompt by Assessment.Brief().
// Absence is data, not an error: Get returns (nil, false, nil) and the prompt
// stays byte-identical to the no-F9 build.
package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// AvoidItem is one do-not-touch entry. Kind ∈ {window, ip, endpoint, other};
// Value carries the schedule window, address or endpoint path; Note explains.
type AvoidItem struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Note  string `json:"note"`
}

// CredItem is one known credential. Passwords/keys never leave plaintext
// outside the sealed known_creds column (secretColumn pattern); Note may name
// where the secret lives, not repeat it.
type CredItem struct {
	Role     string `json:"role"`
	Username string `json:"username"`
	Note     string `json:"note"`
}

// PriorItem links a previous finding id (free-form string, e.g. "F-12") with
// its severity label and why it matters now.
type PriorItem struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Note     string `json:"note"`
}

// SpecItem is one API spec / document reference (name + repo location).
type SpecItem struct {
	Name     string `json:"name"`
	Location string `json:"location"`
}

// Assessment is the whole operator guidance blob for one task. Zero value =
// nothing declared (Brief() then renders "").
type Assessment struct {
	RiskAreas     string      `json:"risk_areas"`
	AvoidLists    []AvoidItem `json:"avoid_lists"`
	KnownCreds    []CredItem  `json:"known_creds"`
	PriorFindings []PriorItem `json:"prior_findings"`
	APISpecs      []SpecItem  `json:"api_specs"`
	SpecsNotes    string      `json:"specs_notes"`
}

// ErrBadAvoidKind marks an Assessment whose avoid entry carries a kind outside
// the pinned set; routes map it to HTTP 400.
var ErrBadAvoidKind = errors.New("bad avoid kind")

func validAvoidKind(kind string) bool {
	switch kind {
	case "window", "ip", "endpoint", "other":
		return true
	}
	return false
}

// jsonOrEmpty keeps JSONB columns as arrays rather than SQL null: a nil slice
// marshals to "null", the column contract says "[]".
func jsonOrEmpty[T any](v []T) (string, error) {
	if v == nil {
		return "[]", nil
	}
	raw, err := json.Marshal(v)
	return string(raw), err
}

// UpsertTaskAssessment stores `a` as the single assessment row of taskID
// (insert or replace, updated_at refreshed). Omitted list fields are stored
// empty — upsert semantics, never merge. Refuses kinds outside the pinned set.
func (d *DB) UpsertTaskAssessment(ctx context.Context, taskID int64, a Assessment) error {
	for _, it := range a.AvoidLists {
		if !validAvoidKind(it.Kind) {
			return fmt.Errorf("%w: %q (want window|ip|endpoint|other)", ErrBadAvoidKind, it.Kind)
		}
	}
	avoidRaw, err := jsonOrEmpty(a.AvoidLists)
	if err != nil {
		return err
	}
	credsRaw, err := jsonOrEmpty(a.KnownCreds)
	if err != nil {
		return err
	}
	priorRaw, err := jsonOrEmpty(a.PriorFindings)
	if err != nil {
		return err
	}
	specsRaw, err := jsonOrEmpty(a.APISpecs)
	if err != nil {
		return err
	}
	sealedCreds, err := sealSecret(colTaskAssessCreds, credsRaw)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `
INSERT INTO task_assessments(task_id, risk_areas, avoid_lists, known_creds, prior_findings, api_specs, specs_notes, updated_at)
VALUES ($1,$2,$3::jsonb,$4::jsonb,$5::jsonb,$6::jsonb,$7, now())
ON CONFLICT (task_id) DO UPDATE SET
  risk_areas     = EXCLUDED.risk_areas,
  avoid_lists    = EXCLUDED.avoid_lists,
  known_creds    = EXCLUDED.known_creds,
  prior_findings = EXCLUDED.prior_findings,
  api_specs      = EXCLUDED.api_specs,
  specs_notes    = EXCLUDED.specs_notes,
  updated_at     = now()`,
		taskID, a.RiskAreas, avoidRaw, sealedCreds, priorRaw, specsRaw, a.SpecsNotes)
	return err
}

// GetTaskAssessment loads the stored assessment. A task without one yields
// (nil, false, nil) — callers distinguish "no guidance yet" from failures.
func (d *DB) GetTaskAssessment(ctx context.Context, taskID int64) (*Assessment, bool, error) {
	var risk, notes string
	var avoidRaw, credsRaw, priorRaw, specsRaw string
	err := d.QueryRowContext(ctx, `
SELECT risk_areas, avoid_lists::text, known_creds::text, prior_findings::text, api_specs::text, specs_notes
FROM task_assessments WHERE task_id=$1`, taskID).
		Scan(&risk, &avoidRaw, &credsRaw, &priorRaw, &specsRaw, &notes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	opened, err := openSecret(colTaskAssessCreds, credsRaw)
	if err != nil {
		return nil, false, err
	}
	a := Assessment{RiskAreas: risk, SpecsNotes: notes}
	if err := unmarshalList(avoidRaw, &a.AvoidLists); err != nil {
		return nil, false, fmt.Errorf("avoid_lists: %w", err)
	}
	if err := unmarshalList(opened, &a.KnownCreds); err != nil {
		return nil, false, fmt.Errorf("known_creds: %w", err)
	}
	if err := unmarshalList(priorRaw, &a.PriorFindings); err != nil {
		return nil, false, fmt.Errorf("prior_findings: %w", err)
	}
	if err := unmarshalList(specsRaw, &a.APISpecs); err != nil {
		return nil, false, fmt.Errorf("api_specs: %w", err)
	}
	return &a, true, nil
}

func unmarshalList[T any](raw string, dst *[]T) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return json.Unmarshal([]byte(raw), dst)
}

// Brief rendering pins (docs/superpowers/plans/2026-12-03-artex-onda5):
//   - fixed section order, each section omitted when empty;
//   - items with an empty primary field are dropped (avoid needs kind+value);
//   - optional parts (note/severity/username/location) vanish with their
//     separators when empty;
//   - cap 8192 bytes UTF-8, rune-safe cut + "\n_(truncated)_" suffix;
//   - deterministic: identical Assessment -> identical bytes.
const briefHeader = "## ASSESSMENT GUIDANCE (operator-provided; constraints are binding)\n"
const briefTruncSuffix = "\n_(truncated)_"

func (a Assessment) Brief() string {
	var secs []string
	add := func(title, body string) {
		secs = append(secs, "### "+title+"\n"+body)
	}

	if strings.TrimSpace(a.RiskAreas) != "" {
		add("Risk areas", strings.TrimRight(a.RiskAreas, "\n"))
	}

	var avoid []string
	for _, it := range a.AvoidLists {
		if it.Kind == "" || it.Value == "" || !validAvoidKind(it.Kind) {
			continue
		}
		line := "- [" + it.Kind + "] " + it.Value
		if it.Note != "" {
			line += " — " + it.Note
		}
		avoid = append(avoid, line)
	}
	if len(avoid) > 0 {
		add("Do-not-touch (avoid-list)", strings.Join(avoid, "\n"))
	}

	var creds []string
	for _, it := range a.KnownCreds {
		if it.Role == "" {
			continue
		}
		line := "- " + it.Role
		if it.Username != "" {
			line += " / " + it.Username
		}
		if it.Note != "" {
			line += " — " + it.Note
		}
		creds = append(creds, line)
	}
	if len(creds) > 0 {
		add("Known credentials", strings.Join(creds, "\n"))
	}

	var prior []string
	for _, it := range a.PriorFindings {
		if it.ID == "" {
			continue
		}
		line := "- " + it.ID
		if it.Severity != "" {
			line += " (" + it.Severity + ")"
		}
		if it.Note != "" {
			line += ": " + it.Note
		}
		prior = append(prior, line)
	}
	if len(prior) > 0 {
		add("Prior findings", strings.Join(prior, "\n"))
	}

	var specs []string
	for _, it := range a.APISpecs {
		if it.Name == "" {
			continue
		}
		line := "- " + it.Name
		if it.Location != "" {
			line += ": " + it.Location
		}
		specs = append(specs, line)
	}
	if len(specs) > 0 {
		add("Specs / API docs", strings.Join(specs, "\n"))
	}

	if strings.TrimSpace(a.SpecsNotes) != "" {
		add("Notes", strings.TrimRight(a.SpecsNotes, "\n"))
	}

	if len(secs) == 0 {
		return ""
	}
	out := briefHeader + strings.Join(secs, "\n") + "\n"
	if len(out) > 8192 {
		return cutUTF8Bytes(out, 8192-len(briefTruncSuffix)) + briefTruncSuffix
	}
	return out
}

// cutUTF8 truncates s to at most maxBytes bytes, backing off whole runes so
// the result stays valid UTF-8 (Brief's cap test relies on it).
func cutUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	out := s[:maxBytes]
	for len(out) > 0 && !utf8.ValidString(out) {
		out = out[:len(out)-1]
	}
	return out
}
