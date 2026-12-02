package db

import (
	"fmt"
	"strings"
)

// CompendiumEnabled returns the set of customer-tier Compendium source ids
// enabled for one company. Base-tier sources are not stored here (they are
// available to every company), so this is only the customer assignments.
func (s *CompanyStore) CompendiumEnabled(companyID int64) (map[string]bool, error) {
	rows, err := s.db.Query(
		`SELECT source_id FROM company_compendium WHERE company_id=$1 AND enabled=true`, companyID)
	if err != nil {
		return nil, fmt.Errorf("compendium enabled: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		id = strings.TrimSpace(id)
		if id != "" {
			out[id] = true
		}
	}
	return out, rows.Err()
}

// SetCompendium replaces a company's enabled customer sources with exactly the
// given ids (empty clears them). It is atomic: either the whole set is replaced
// or nothing changes.
func (s *CompanyStore) SetCompendium(companyID int64, sourceIDs []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM company_compendium WHERE company_id=$1`, companyID); err != nil {
		return fmt.Errorf("compendium clear: %w", err)
	}
	seen := map[string]bool{}
	for _, raw := range sourceIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if _, err := tx.Exec(
			`INSERT INTO company_compendium(company_id, source_id, enabled, updated_at)
			 VALUES ($1,$2,true,now())
			 ON CONFLICT (company_id, source_id) DO UPDATE SET enabled=true, updated_at=now()`,
			companyID, id); err != nil {
			return fmt.Errorf("compendium set %q: %w", id, err)
		}
	}
	return tx.Commit()
}

// CompendiumEnabledForTask unions the enabled customer sources of every company
// in a task's scope. A task with no company scope returns an empty set, so only
// base-tier sources are visible to it.
func (s *CompanyStore) CompendiumEnabledForTask(taskID int64) (map[string]bool, error) {
	if taskID <= 0 {
		return map[string]bool{}, nil
	}
	rows, err := s.db.Query(
		`SELECT DISTINCT cc.source_id
		   FROM task_scope ts
		   JOIN company_compendium cc ON cc.company_id = ts.company_id
		  WHERE ts.task_id = $1 AND ts.company_id IS NOT NULL AND cc.enabled = true`, taskID)
	if err != nil {
		return nil, fmt.Errorf("compendium for task: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		id = strings.TrimSpace(id)
		if id != "" {
			out[id] = true
		}
	}
	return out, rows.Err()
}

// DeleteCompendiumSource removes every company's assignment of one source (used
// when an imported corpus is deleted).
func (s *CompanyStore) DeleteCompendiumSource(sourceID string) error {
	id := strings.TrimSpace(sourceID)
	if id == "" {
		return nil
	}
	if _, err := s.db.Exec(`DELETE FROM company_compendium WHERE source_id=$1`, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM compendium_global WHERE source_id=$1`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM compendium_owner WHERE source_id=$1`, id)
	return err
}

// CompendiumGlobal returns the set of source ids marked available to every
// customer.
func (s *CompanyStore) CompendiumGlobal() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT source_id FROM compendium_global`)
	if err != nil {
		return nil, fmt.Errorf("compendium global: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		id = strings.TrimSpace(id)
		if id != "" {
			out[id] = true
		}
	}
	return out, rows.Err()
}

// SetCompendiumGlobal marks (on) or unmarks (off) a source as available to every
// customer.
func (s *CompanyStore) SetCompendiumGlobal(sourceID string, on bool) error {
	id := strings.TrimSpace(sourceID)
	if id == "" {
		return fmt.Errorf("source id is required")
	}
	if on {
		_, err := s.db.Exec(
			`INSERT INTO compendium_global(source_id, updated_at) VALUES ($1, now())
			 ON CONFLICT (source_id) DO UPDATE SET updated_at = now()`, id)
		return err
	}
	_, err := s.db.Exec(`DELETE FROM compendium_global WHERE source_id=$1`, id)
	return err
}

// TaskCompanies returns the distinct company ids in a task's scope.
func (s *CompanyStore) TaskCompanies(taskID int64) ([]int64, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(
		`SELECT DISTINCT company_id FROM task_scope WHERE task_id=$1 AND company_id IS NOT NULL ORDER BY company_id`, taskID)
	if err != nil {
		return nil, fmt.Errorf("task companies: %w", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetCompendiumOwner records the owning company of an agent-built corpus.
func (s *CompanyStore) SetCompendiumOwner(sourceID string, companyID int64) error {
	id := strings.TrimSpace(sourceID)
	if id == "" {
		return fmt.Errorf("source id is required")
	}
	_, err := s.db.Exec(
		`INSERT INTO compendium_owner(source_id, company_id) VALUES ($1,$2)
		 ON CONFLICT (source_id) DO UPDATE SET company_id=EXCLUDED.company_id`, id, companyID)
	return err
}

// CompendiumOwners returns source_id -> owning company_id for every owned corpus.
func (s *CompanyStore) CompendiumOwners() (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT source_id, company_id FROM compendium_owner`)
	if err != nil {
		return nil, fmt.Errorf("compendium owners: %w", err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var cid int64
		if err := rows.Scan(&id, &cid); err != nil {
			return nil, err
		}
		out[strings.TrimSpace(id)] = cid
	}
	return out, rows.Err()
}

// AssignCompendiumToCompany enables one source for one company (used to auto-assign
// an agent-built corpus to its owning company).
func (s *CompanyStore) AssignCompendiumToCompany(companyID int64, sourceID string) error {
	id := strings.TrimSpace(sourceID)
	if id == "" {
		return fmt.Errorf("source id is required")
	}
	_, err := s.db.Exec(
		`INSERT INTO company_compendium(company_id, source_id, enabled, updated_at)
		 VALUES ($1,$2,true,now())
		 ON CONFLICT (company_id, source_id) DO UPDATE SET enabled=true, updated_at=now()`,
		companyID, id)
	return err
}
