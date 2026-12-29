package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Storage for saved program scopes. A saved program is the pasted text plus the
// parsed entries the operator saw in the preview, so applying it to the next
// task does not re-read the page and does not depend on the parser staying
// identical.

// ProgramScope is one saved program.
type ProgramScope struct {
	ID           int64               `json:"id"`
	CompanyID    *int64              `json:"company_id,omitempty"`
	Name         string              `json:"name"`
	SourceURL    string              `json:"source_url"`
	InScopeText  string              `json:"in_scope"`
	OutScopeText string              `json:"out_scope"`
	Entries      []ProgramScopeEntry `json:"entries"`
	CreatedAt    time.Time           `json:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at"`
}

// TaskProgramScope records which saved program a task was created from.
type TaskProgramScope struct {
	TaskID        int64     `json:"task_id"`
	ProgramID     *int64    `json:"program_id,omitempty"`
	ProgramName   string    `json:"program_name"`
	InScopeCount  int       `json:"in_scope_count"`
	OutScopeCount int       `json:"out_scope_count"`
	AppliedAt     time.Time `json:"applied_at"`
}

const programScopeCols = `id, company_id, name, source_url, in_scope_text, out_scope_text, created_at, updated_at`

func scanProgramScope(row interface{ Scan(...any) error }) (ProgramScope, error) {
	var (
		ps        ProgramScope
		companyID sql.NullInt64
	)
	if err := row.Scan(&ps.ID, &companyID, &ps.Name, &ps.SourceURL, &ps.InScopeText, &ps.OutScopeText, &ps.CreatedAt, &ps.UpdatedAt); err != nil {
		return ps, err
	}
	if companyID.Valid {
		id := companyID.Int64
		ps.CompanyID = &id
	}
	return ps, nil
}

// ListProgramScopes returns the saved programs, newest first. companyID <= 0
// lists every program; a positive companyID lists the programs of that company
// plus the ones saved without a company, which are offered everywhere.
func (s *AssetStore) ListProgramScopes(companyID int64) ([]ProgramScope, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if companyID > 0 {
		rows, err = s.db.Query(`SELECT `+programScopeCols+` FROM program_scopes
WHERE company_id IS NULL OR company_id=$1 ORDER BY lower(name)`, companyID)
	} else {
		rows, err = s.db.Query(`SELECT ` + programScopeCols + ` FROM program_scopes ORDER BY lower(name)`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProgramScope{}
	for rows.Next() {
		ps, err := scanProgramScope(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ps)
	}
	return out, rows.Err()
}

// GetProgramScope loads one saved program with its parsed entries.
func (s *AssetStore) GetProgramScope(id int64) (*ProgramScope, error) {
	if id <= 0 {
		return nil, fmt.Errorf("bad program id")
	}
	ps, err := scanProgramScope(s.db.QueryRow(`SELECT `+programScopeCols+` FROM program_scopes WHERE id=$1`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	entries, err := s.programScopeEntries(id)
	if err != nil {
		return nil, err
	}
	ps.Entries = entries
	return &ps, nil
}

func (s *AssetStore) programScopeEntries(programID int64) ([]ProgramScopeEntry, error) {
	rows, err := s.db.Query(`SELECT direction, line_no, raw, kind, value, note
FROM program_scope_entries WHERE program_id=$1 ORDER BY direction DESC, line_no`, programID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProgramScopeEntry{}
	for rows.Next() {
		var e ProgramScopeEntry
		if err := rows.Scan(&e.Direction, &e.Line, &e.Raw, &e.Kind, &e.Value, &e.Note); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ProgramScopeInput is a save or update request after the text has been parsed.
type ProgramScopeInput struct {
	CompanyID    int64 // 0 = offered for every company
	Name         string
	SourceURL    string
	InScopeText  string // the pasted text as the operator left it
	OutScopeText string
	Parsed       ParsedProgramScope
}

func validateProgramScopeInput(in ProgramScopeInput) (ProgramScopeInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.SourceURL = strings.TrimSpace(in.SourceURL)
	if in.Name == "" {
		return in, fmt.Errorf("a program scope needs a name")
	}
	if len(in.Name) > 200 {
		return in, fmt.Errorf("the program name is longer than 200 characters")
	}
	if len(in.SourceURL) > 2048 {
		return in, fmt.Errorf("the source URL is longer than 2048 characters")
	}
	if len(in.Parsed.Issues) > 0 {
		return in, fmt.Errorf("fix the %d line(s) the preview reports before saving", len(in.Parsed.Issues))
	}
	if len(in.Parsed.Entries) == 0 {
		return in, fmt.Errorf("a program scope needs at least one entry")
	}
	return in, nil
}

// CreateProgramScope saves a parsed program.
func (s *AssetStore) CreateProgramScope(in ProgramScopeInput) (ProgramScope, error) {
	in, err := validateProgramScopeInput(in)
	if err != nil {
		return ProgramScope{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return ProgramScope{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var companyID any
	if in.CompanyID > 0 {
		companyID = in.CompanyID
	}
	var id int64
	if err := tx.QueryRow(`INSERT INTO program_scopes(company_id, name, source_url, in_scope_text, out_scope_text)
VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		companyID, in.Name, in.SourceURL, in.pastedText(ProgramDirectionIn), in.pastedText(ProgramDirectionOut)).Scan(&id); err != nil {
		return ProgramScope{}, programScopeWriteError(err)
	}
	if err := insertProgramScopeEntries(tx, id, in.Parsed.Entries); err != nil {
		return ProgramScope{}, err
	}
	if err := tx.Commit(); err != nil {
		return ProgramScope{}, err
	}
	ps, err := s.GetProgramScope(id)
	if err != nil {
		return ProgramScope{}, err
	}
	return *ps, nil
}

// UpdateProgramScope replaces the text, the parsed entries and the name of a
// saved program. Tasks created from the earlier version keep the scope rows and
// block rules they were built with; only the next task sees the new text.
func (s *AssetStore) UpdateProgramScope(id int64, in ProgramScopeInput) (ProgramScope, error) {
	if id <= 0 {
		return ProgramScope{}, fmt.Errorf("bad program id")
	}
	in, err := validateProgramScopeInput(in)
	if err != nil {
		return ProgramScope{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return ProgramScope{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var companyID any
	if in.CompanyID > 0 {
		companyID = in.CompanyID
	}
	res, err := tx.Exec(`UPDATE program_scopes
SET company_id=$2, name=$3, source_url=$4, in_scope_text=$5, out_scope_text=$6, updated_at=now()
WHERE id=$1`,
		id, companyID, in.Name, in.SourceURL, in.pastedText(ProgramDirectionIn), in.pastedText(ProgramDirectionOut))
	if err != nil {
		return ProgramScope{}, programScopeWriteError(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return ProgramScope{}, err
	} else if n == 0 {
		return ProgramScope{}, fmt.Errorf("program scope not found")
	}
	if _, err := tx.Exec(`DELETE FROM program_scope_entries WHERE program_id=$1`, id); err != nil {
		return ProgramScope{}, err
	}
	if err := insertProgramScopeEntries(tx, id, in.Parsed.Entries); err != nil {
		return ProgramScope{}, err
	}
	if err := tx.Commit(); err != nil {
		return ProgramScope{}, err
	}
	ps, err := s.GetProgramScope(id)
	if err != nil {
		return ProgramScope{}, err
	}
	return *ps, nil
}

// DeleteProgramScope removes a saved program. Tasks created from it keep their
// task_program_scopes row with the program name.
func (s *AssetStore) DeleteProgramScope(id int64) (bool, error) {
	if id <= 0 {
		return false, fmt.Errorf("bad program id")
	}
	res, err := s.db.Exec(`DELETE FROM program_scopes WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func insertProgramScopeEntries(tx *sql.Tx, programID int64, entries []ProgramScopeEntry) error {
	for _, e := range entries {
		if _, err := tx.Exec(`INSERT INTO program_scope_entries(program_id, direction, line_no, raw, kind, value, note)
VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
			programID, e.Direction, e.Line, e.Raw, e.Kind, e.Value, e.Note); err != nil {
			return fmt.Errorf("insert program scope entry %q: %w", e.Raw, err)
		}
	}
	return nil
}

// programScopeWriteError turns the one unique-name collision into a sentence an
// operator can act on.
func programScopeWriteError(err error) error {
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), "uq_program_scopes_name") {
		return fmt.Errorf("a program scope with that name already exists")
	}
	return err
}

// RecordTaskProgramScope records the program a task was created from.
func (s *AssetStore) RecordTaskProgramScope(taskID, programID int64, name string, inScope, outScope int) error {
	var pid any
	if programID > 0 {
		pid = programID
	}
	_, err := s.db.Exec(`INSERT INTO task_program_scopes(task_id, program_id, program_name, in_scope_count, out_scope_count)
VALUES ($1,$2,$3,$4,$5) ON CONFLICT (task_id, program_name) DO NOTHING`, taskID, pid, name, inScope, outScope)
	return err
}

// ListTaskProgramScopes returns the programs a task was created from.
func (s *AssetStore) ListTaskProgramScopes(taskID int64) ([]TaskProgramScope, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT task_id, program_id, program_name, in_scope_count, out_scope_count, applied_at
FROM task_program_scopes WHERE task_id=$1 ORDER BY applied_at`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskProgramScope{}
	for rows.Next() {
		var (
			ts  TaskProgramScope
			pid sql.NullInt64
		)
		if err := rows.Scan(&ts.TaskID, &pid, &ts.ProgramName, &ts.InScopeCount, &ts.OutScopeCount, &ts.AppliedAt); err != nil {
			return nil, err
		}
		if pid.Valid {
			id := pid.Int64
			ts.ProgramID = &id
		}
		out = append(out, ts)
	}
	return out, rows.Err()
}

// pastedText is the text to keep for one direction: the box as the operator
// left it, or the kept lines when a caller built the input from entries only.
func (in ProgramScopeInput) pastedText(direction string) string {
	if direction == ProgramDirectionIn && strings.TrimSpace(in.InScopeText) != "" {
		return in.InScopeText
	}
	if direction == ProgramDirectionOut && strings.TrimSpace(in.OutScopeText) != "" {
		return in.OutScopeText
	}
	return in.Parsed.sourceText(direction)
}

// sourceText returns the kept lines of one direction.
func (p ParsedProgramScope) sourceText(direction string) string {
	lines := make([]string, 0, len(p.Entries))
	for _, e := range p.Entries {
		if e.Direction == direction {
			lines = append(lines, e.Raw)
		}
	}
	return strings.Join(lines, "\n")
}
