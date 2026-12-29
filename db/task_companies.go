package db

import (
	"fmt"
)

// Company links on an existing task (issue #1679). A task's company scope is
// what filters it in the sidebar and what attributes its assets, but until now
// the only way to create the link was to pass company_ids at creation or to
// write the row by hand. These three calls are the operator's path: list the
// links, add one as approved, remove one.

// TaskCompanyLink is one company attached to a task, with the state the UI needs
// to show whether the link actually authorizes anything.
type TaskCompanyLink struct {
	CompanyID int64  `json:"company_id"`
	Name      string `json:"name"`
	Approved  bool   `json:"approved_by_operator"`
	Source    string `json:"source"`
}

// ListTaskCompanyLinks returns every company link on a task, approved or not, so
// the UI can show a link the agent created and let an operator approve it.
func (d *DB) ListTaskCompanyLinks(taskID int64) ([]TaskCompanyLink, error) {
	rows, err := d.Query(`
SELECT ts.company_id, COALESCE(c.name,''), COALESCE(ts.approved_by_operator,false), COALESCE(ts.source,'')
FROM task_scope ts
LEFT JOIN companies c ON c.id = ts.company_id
WHERE ts.task_id=$1 AND ts.kind='company' AND ts.company_id IS NOT NULL
ORDER BY COALESCE(c.name,''), ts.company_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	links := []TaskCompanyLink{}
	for rows.Next() {
		var link TaskCompanyLink
		if err := rows.Scan(&link.CompanyID, &link.Name, &link.Approved, &link.Source); err != nil {
			return nil, err
		}
		links = append(links, link)
	}
	return links, rows.Err()
}

// LinkTaskCompany attaches one company to a task. Repeating the call is a no-op
// rather than a second row: the table has no unique key on the pair, and two
// rows for one company would double its scope in every aggregate.
func (d *DB) LinkTaskCompany(taskID, companyID int64, approved bool) (created bool, err error) {
	if taskID <= 0 || companyID <= 0 {
		return false, fmt.Errorf("task id and company id must be positive")
	}
	var exists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM companies WHERE id=$1)`, companyID).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		return false, ErrCompanyNotFound
	}
	res, err := d.Exec(`
INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator)
SELECT $1, 'company', $2, 'manual', $3
WHERE NOT EXISTS (
  SELECT 1 FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2
)`, taskID, companyID, approved)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SetTaskCompanyApproval flips the approval flag on an existing link, so an
// operator can approve a link the agent created without deleting and re-adding
// it (which would lose the row's source and its creation time).
func (d *DB) SetTaskCompanyApproval(taskID, companyID int64, approved bool) (bool, error) {
	res, err := d.Exec(`
UPDATE task_scope SET approved_by_operator=$3
WHERE task_id=$1 AND kind='company' AND company_id=$2 AND approved_by_operator IS DISTINCT FROM $3`, taskID, companyID, approved)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// UnlinkTaskCompany removes a company link. It reports whether a row was
// deleted, so the caller can answer 404 for a link that was not there.
func (d *DB) UnlinkTaskCompany(taskID, companyID int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`, taskID, companyID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
