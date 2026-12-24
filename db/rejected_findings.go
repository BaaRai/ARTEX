package db

// RejectedFindings returns the finding nodes of this task that triage marked as
// false positives. Duplicates and ignored findings are not among them: what they
// describe is real.
func (s *ExplorationStore) RejectedFindings() (map[int64]bool, error) {
	rows, err := s.db.Query(`SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND payload->>'status'=$3`, s.expID, KindFinding, FindingFalsePositive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
