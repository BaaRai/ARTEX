// Package store keeps the plugin's own lightweight state in a single SQLite
// file (plugin.sqlite) next to the traffic index: projects, scope rules,
// assets, findings and the bindings that tie findings to recorded traffic.
// It deliberately depends on no external database server.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// Store is the plugin state database.
type Store struct{ db *sql.DB }

// Open creates the directory when needed and applies the schema.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection keeps writers serialized; the plugin's load is tiny and a
	// single writer avoids SQLITE_BUSY retries entirely.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS projects (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL UNIQUE,
			program_type TEXT NOT NULL DEFAULT 'authorized_pentest'
				CHECK (program_type IN ('exclusive_src','public_src','authorized_pentest')),
			notes TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		)`,
		`CREATE TABLE IF NOT EXISTS scope_rules (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
			rule_type TEXT NOT NULL
				CHECK (rule_type IN ('allow_domain','allow_url','deny_domain','deny_path','ignored_vendor')),
			pattern TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			UNIQUE (project_id, rule_type, pattern)
		)`,
		`CREATE TABLE IF NOT EXISTS assets (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
			kind TEXT NOT NULL CHECK (kind IN ('domain','subdomain','app','endpoint')),
			value TEXT NOT NULL,
			source TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '[]',
			status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','reviewing','tested','out_of_scope')),
			updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
			UNIQUE (project_id, kind, value)
		)`,
		`CREATE TABLE IF NOT EXISTS findings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
			title TEXT NOT NULL,
			vuln_type TEXT NOT NULL DEFAULT '',
			severity TEXT NOT NULL DEFAULT '',
			target_url TEXT NOT NULL DEFAULT '',
			feature_point TEXT NOT NULL DEFAULT '',
			repro_steps TEXT NOT NULL DEFAULT '',
			impact_proof TEXT NOT NULL DEFAULT '',
			remediation TEXT NOT NULL DEFAULT '',
			verified_by_human INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'draft',
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
			updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		)`,
		`CREATE TABLE IF NOT EXISTS finding_traffic_bindings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
			exchange_id TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'proof' CHECK (role IN ('repro','proof','baseline')),
			verbatim_quote TEXT NOT NULL,
			verified_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
			UNIQUE (finding_id, exchange_id, role)
		)`,
		`CREATE TABLE IF NOT EXISTS state (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_scope_rules_project ON scope_rules(project_id)`,
		`CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_id)`,
		`CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id)`,
		`CREATE INDEX IF NOT EXISTS idx_bindings_finding ON finding_traffic_bindings(finding_id)`,
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range stmts {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("store migration: %w", err)
		}
	}
	return tx.Commit()
}

// --- projects ---

// Project is one SRC program / assessment workspace.
type Project struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	ProgramType string `json:"program_type"`
	Notes       string `json:"notes"`
	CreatedAt   string `json:"created_at"`
}

// CreateProject inserts a project and returns it.
func (s *Store) CreateProject(name, programType, notes string) (Project, error) {
	if programType == "" {
		programType = "authorized_pentest"
	}
	res, err := s.db.Exec(`INSERT INTO projects(name, program_type, notes) VALUES(?,?,?)`, name, programType, notes)
	if err != nil {
		return Project{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Project{}, err
	}
	return s.GetProject(id)
}

// ListProjects returns all projects ordered by creation.
func (s *Store) ListProjects() ([]Project, error) {
	rows, err := s.db.Query(`SELECT id,name,program_type,notes,created_at FROM projects ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		var p Project
		if err := rows.Scan(&p.ID, &p.Name, &p.ProgramType, &p.Notes, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetProject loads one project by id.
func (s *Store) GetProject(id int64) (Project, error) {
	var p Project
	err := s.db.QueryRow(`SELECT id,name,program_type,notes,created_at FROM projects WHERE id=?`, id).
		Scan(&p.ID, &p.Name, &p.ProgramType, &p.Notes, &p.CreatedAt)
	return p, err
}

// ProjectByName finds a project by its unique name.
func (s *Store) ProjectByName(name string) (Project, error) {
	var p Project
	err := s.db.QueryRow(`SELECT id,name,program_type,notes,created_at FROM projects WHERE name=?`, name).
		Scan(&p.ID, &p.Name, &p.ProgramType, &p.Notes, &p.CreatedAt)
	return p, err
}

// UpdateProject changes the mutable fields of a project.
func (s *Store) UpdateProject(id int64, programType, notes string) error {
	_, err := s.db.Exec(`UPDATE projects SET program_type=?, notes=? WHERE id=?`, programType, notes, id)
	return err
}

// SetActiveProject remembers the project the tools operate on.
func (s *Store) SetActiveProject(id int64) error {
	_, err := s.db.Exec(`INSERT INTO state(key,value) VALUES('active_project',?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, fmt.Sprint(id))
	return err
}

// ActiveProject returns the remembered project, or ErrNoProject.
func (s *Store) ActiveProject() (Project, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM state WHERE key='active_project'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, ErrNoProject
	}
	if err != nil {
		return Project{}, err
	}
	var id int64
	if _, err := fmt.Sscan(v, &id); err != nil {
		return Project{}, ErrNoProject
	}
	return s.GetProject(id)
}

// ErrNoProject means no project is active yet.
var ErrNoProject = errors.New("no active project: create one with project_manage (action=create) or select it with action=use")

// --- scope rules ---

// ScopeRule is one allow/deny/ignored-vendor entry of a project.
type ScopeRule struct {
	ID        int64  `json:"id"`
	ProjectID int64  `json:"project_id"`
	RuleType  string `json:"rule_type"`
	Pattern   string `json:"pattern"`
	Reason    string `json:"reason"`
}

// AddScopeRule inserts a rule (idempotent on type+pattern).
func (s *Store) AddScopeRule(projectID int64, ruleType, pattern, reason string) (ScopeRule, error) {
	_, err := s.db.Exec(`INSERT INTO scope_rules(project_id,rule_type,pattern,reason) VALUES(?,?,?,?)
		ON CONFLICT(project_id,rule_type,pattern) DO UPDATE SET reason=excluded.reason`,
		projectID, ruleType, pattern, reason)
	if err != nil {
		return ScopeRule{}, err
	}
	var r ScopeRule
	err = s.db.QueryRow(`SELECT id,project_id,rule_type,pattern,reason FROM scope_rules
		WHERE project_id=? AND rule_type=? AND pattern=?`, projectID, ruleType, pattern).
		Scan(&r.ID, &r.ProjectID, &r.RuleType, &r.Pattern, &r.Reason)
	return r, err
}

// RemoveScopeRule deletes by id, or by type+pattern when id is 0.
func (s *Store) RemoveScopeRule(projectID, id int64, ruleType, pattern string) (int64, error) {
	var res sql.Result
	var err error
	if id != 0 {
		res, err = s.db.Exec(`DELETE FROM scope_rules WHERE project_id=? AND id=?`, projectID, id)
	} else {
		res, err = s.db.Exec(`DELETE FROM scope_rules WHERE project_id=? AND rule_type=? AND pattern=?`, projectID, ruleType, pattern)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListScopeRules returns a project's rules ordered by id.
func (s *Store) ListScopeRules(projectID int64) ([]ScopeRule, error) {
	rows, err := s.db.Query(`SELECT id,project_id,rule_type,pattern,reason FROM scope_rules
		WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScopeRule
	for rows.Next() {
		var r ScopeRule
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.RuleType, &r.Pattern, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- assets ---

// Asset is one domain/app/endpoint recorded for a project.
type Asset struct {
	ID        int64  `json:"id"`
	ProjectID int64  `json:"project_id"`
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Source    string `json:"source"`
	TagsJSON  string `json:"tags_json"`
	Status    string `json:"status"`
	UpdatedAt string `json:"updated_at"`
}

// UpsertAsset inserts or refreshes an asset and reports whether it was new.
func (s *Store) UpsertAsset(projectID int64, kind, value, source, tagsJSON string) (bool, error) {
	if tagsJSON == "" {
		tagsJSON = "[]"
	}
	res, err := s.db.Exec(`INSERT INTO assets(project_id,kind,value,source,tags_json) VALUES(?,?,?,?,?)
		ON CONFLICT(project_id,kind,value) DO UPDATE SET source=excluded.source, updated_at=?
		`, projectID, kind, value, source, tagsJSON, now())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	// ON CONFLICT DO UPDATE also reports 1; the caller only needs a count of
	// touched rows, so treat any successful write as one.
	return n > 0, err
}

// ListAssets returns a project's assets, optionally filtered by status.
func (s *Store) ListAssets(projectID int64, status string) ([]Asset, error) {
	q := `SELECT id,project_id,kind,value,source,tags_json,status,updated_at FROM assets WHERE project_id=?`
	args := []any{projectID}
	if status != "" {
		q += ` AND status=?`
		args = append(args, status)
	}
	q += ` ORDER BY kind, value`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Asset
	for rows.Next() {
		var a Asset
		if err := rows.Scan(&a.ID, &a.ProjectID, &a.Kind, &a.Value, &a.Source, &a.TagsJSON, &a.Status, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AssetByValue finds one asset.
func (s *Store) AssetByValue(projectID int64, value string) (Asset, error) {
	var a Asset
	err := s.db.QueryRow(`SELECT id,project_id,kind,value,source,tags_json,status,updated_at FROM assets
		WHERE project_id=? AND value=? ORDER BY id LIMIT 1`, projectID, value).
		Scan(&a.ID, &a.ProjectID, &a.Kind, &a.Value, &a.Source, &a.TagsJSON, &a.Status, &a.UpdatedAt)
	return a, err
}

// SetAssetStatus marks an asset's testing state.
func (s *Store) SetAssetStatus(id int64, status string) error {
	_, err := s.db.Exec(`UPDATE assets SET status=?, updated_at=? WHERE id=?`, status, now(), id)
	return err
}

// --- findings ---

// Finding is a human-verified vulnerability draft.
type Finding struct {
	ID              int64  `json:"id"`
	ProjectID       int64  `json:"project_id"`
	Title           string `json:"title"`
	VulnType        string `json:"vuln_type"`
	Severity        string `json:"severity"`
	TargetURL       string `json:"target_url"`
	FeaturePoint    string `json:"feature_point"`
	ReproSteps      string `json:"repro_steps"`
	ImpactProof     string `json:"impact_proof"`
	Remediation     string `json:"remediation"`
	VerifiedByHuman bool   `json:"verified_by_human"`
	Status          string `json:"status"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

// CreateFinding inserts a finding.
func (s *Store) CreateFinding(f Finding) (Finding, error) {
	if f.Status == "" {
		f.Status = "draft"
	}
	res, err := s.db.Exec(`INSERT INTO findings(
		project_id,title,vuln_type,severity,target_url,feature_point,repro_steps,impact_proof,remediation,verified_by_human,status)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		f.ProjectID, f.Title, f.VulnType, f.Severity, f.TargetURL, f.FeaturePoint, f.ReproSteps, f.ImpactProof, f.Remediation, boolInt(f.VerifiedByHuman), f.Status)
	if err != nil {
		return Finding{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Finding{}, err
	}
	return s.GetFinding(id)
}

// UpdateFinding rewrites the editable fields of a finding.
func (s *Store) UpdateFinding(f Finding) error {
	_, err := s.db.Exec(`UPDATE findings SET title=?, vuln_type=?, severity=?, target_url=?, feature_point=?,
		repro_steps=?, impact_proof=?, remediation=?, verified_by_human=?, status=?, updated_at=? WHERE id=?`,
		f.Title, f.VulnType, f.Severity, f.TargetURL, f.FeaturePoint, f.ReproSteps, f.ImpactProof,
		f.Remediation, boolInt(f.VerifiedByHuman), f.Status, now(), f.ID)
	return err
}

// GetFinding loads one finding.
func (s *Store) GetFinding(id int64) (Finding, error) {
	row := s.db.QueryRow(`SELECT id,project_id,title,vuln_type,severity,target_url,feature_point,repro_steps,
		impact_proof,remediation,verified_by_human,status,created_at,updated_at FROM findings WHERE id=?`, id)
	return scanFinding(row)
}

// ListFindings returns a project's findings, newest first.
func (s *Store) ListFindings(projectID int64) ([]Finding, error) {
	rows, err := s.db.Query(`SELECT id,project_id,title,vuln_type,severity,target_url,feature_point,repro_steps,
		impact_proof,remediation,verified_by_human,status,created_at,updated_at FROM findings
		WHERE project_id=? ORDER BY id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

type scanner interface {
	Scan(dest ...any) error
}

func scanFinding(sc scanner) (Finding, error) {
	var f Finding
	var verified int
	err := sc.Scan(&f.ID, &f.ProjectID, &f.Title, &f.VulnType, &f.Severity, &f.TargetURL, &f.FeaturePoint,
		&f.ReproSteps, &f.ImpactProof, &f.Remediation, &verified, &f.Status, &f.CreatedAt, &f.UpdatedAt)
	f.VerifiedByHuman = verified != 0
	return f, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- traffic bindings ---

// Binding ties a finding to a recorded exchange with a verbatim quote.
type Binding struct {
	ID            int64  `json:"id"`
	FindingID     int64  `json:"finding_id"`
	ExchangeID    string `json:"exchange_id"`
	Role          string `json:"role"`
	VerbatimQuote string `json:"verbatim_quote"`
	VerifiedAt    string `json:"verified_at"`
}

// BindTraffic stores a verified evidence binding.
func (s *Store) BindTraffic(findingID int64, exchangeID, role, quote string) (Binding, error) {
	if role == "" {
		role = "proof"
	}
	_, err := s.db.Exec(`INSERT INTO finding_traffic_bindings(finding_id,exchange_id,role,verbatim_quote)
		VALUES(?,?,?,?)
		ON CONFLICT(finding_id,exchange_id,role) DO UPDATE SET verbatim_quote=excluded.verbatim_quote, verified_at=?`,
		findingID, exchangeID, role, quote, now())
	if err != nil {
		return Binding{}, err
	}
	var b Binding
	err = s.db.QueryRow(`SELECT id,finding_id,exchange_id,role,verbatim_quote,verified_at
		FROM finding_traffic_bindings WHERE finding_id=? AND exchange_id=? AND role=?`, findingID, exchangeID, role).
		Scan(&b.ID, &b.FindingID, &b.ExchangeID, &b.Role, &b.VerbatimQuote, &b.VerifiedAt)
	return b, err
}

// ListBindings returns a finding's evidence bindings.
func (s *Store) ListBindings(findingID int64) ([]Binding, error) {
	rows, err := s.db.Query(`SELECT id,finding_id,exchange_id,role,verbatim_quote,verified_at
		FROM finding_traffic_bindings WHERE finding_id=? ORDER BY id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Binding
	for rows.Next() {
		var b Binding
		if err := rows.Scan(&b.ID, &b.FindingID, &b.ExchangeID, &b.Role, &b.VerbatimQuote, &b.VerifiedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
