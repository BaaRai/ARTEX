package db

import "context"

// GroundingDrift summarizes how far the lesson store has drifted from the
// findings it rests on, over live (not withdrawn) finding-source evidence.
// Fresh+Drifted+Orphaned = LiveFindingEvidence. StaleGroundedLessons is the
// lesson-level view: non-retired lessons the selection freshness filter would
// now exclude because none of their live evidence is current.
type GroundingDrift struct {
	LiveFindingEvidence  int `json:"live_finding_evidence"`
	Fresh                int `json:"fresh"`
	Drifted              int `json:"drifted"`
	Orphaned             int `json:"orphaned"`
	StaleGroundedLessons int `json:"stale_grounded_lessons"`
}

// RSIGroundingSnapshot reports lesson-evidence grounding drift without changing
// anything: how much live finding-evidence is still current (fresh), how much
// rests on a finding whose evidence_version has moved (drifted), how much points
// at a finding that no longer exists (orphaned), and how many live lessons would
// be held out of injection by the staleness filter. Pure read.
func (d *DB) RSIGroundingSnapshot(ctx context.Context) (GroundingDrift, error) {
	var g GroundingDrift
	if err := d.QueryRowContext(ctx, `
		SELECT
		    COUNT(*),
		    COUNT(*) FILTER (
		        WHERE EXISTS (SELECT 1 FROM findings f
		                      WHERE f.id=e.source_id
		                        AND f.evidence_version=e.grounded_evidence_version)),
		    COUNT(*) FILTER (
		        WHERE EXISTS (SELECT 1 FROM findings f WHERE f.id=e.source_id)
		          AND NOT EXISTS (SELECT 1 FROM findings f
		                          WHERE f.id=e.source_id
		                            AND f.evidence_version=e.grounded_evidence_version)),
		    COUNT(*) FILTER (
		        WHERE NOT EXISTS (SELECT 1 FROM findings f WHERE f.id=e.source_id))
		FROM rsi_lesson_evidence e
		WHERE e.withdrawn_at IS NULL AND e.source_kind='finding'`,
	).Scan(&g.LiveFindingEvidence, &g.Fresh, &g.Drifted, &g.Orphaned); err != nil {
		return GroundingDrift{}, err
	}
	if err := d.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM rsi_lessons l
		WHERE l.status <> 'retired'
		  AND EXISTS (
		        SELECT 1 FROM rsi_lesson_evidence e
		        WHERE e.lesson_id=l.id AND e.withdrawn_at IS NULL)
		  AND NOT EXISTS (
		        SELECT 1 FROM rsi_lesson_evidence e
		        WHERE e.lesson_id=l.id AND e.withdrawn_at IS NULL
		          AND (
		                e.source_kind <> 'finding'
		             OR EXISTS (SELECT 1 FROM findings f
		                        WHERE f.id=e.source_id
		                          AND f.evidence_version=e.grounded_evidence_version)
		          ))`,
	).Scan(&g.StaleGroundedLessons); err != nil {
		return GroundingDrift{}, err
	}
	return g, nil
}

// RegroundStaleLessons is the retire half of staleness re-grounding. It
// withdraws every live finding-source evidence row whose ground has moved — the
// finding is gone, or its current evidence_version no longer matches the version
// the row was grounded on — then retires any lesson left with no live evidence.
// Non-finding evidence (retest, dream) is never touched. A still-confirmed
// finding whose evidence merely moved is re-grounded (re-validated) by the next
// extraction run, which re-adds a live row at the current version; this call
// only removes the stale row. Returns rows withdrawn and lessons retired.
func (d *DB) RegroundStaleLessons(ctx context.Context) (withdrawn int, retired int, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		UPDATE rsi_lesson_evidence e
		SET withdrawn_at=now()
		WHERE e.withdrawn_at IS NULL
		  AND e.source_kind='finding'
		  AND NOT EXISTS (
		      SELECT 1 FROM findings f
		      WHERE f.id=e.source_id
		        AND f.evidence_version=e.grounded_evidence_version
		  )
		RETURNING e.lesson_id`)
	if err != nil {
		return 0, 0, err
	}
	// One RETURNING row per withdrawn evidence row. withdrawn counts rows (a
	// lesson can lose several at once); ids are the distinct lessons to re-check.
	seen := map[int64]bool{}
	var ids []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return 0, 0, err
		}
		withdrawn++
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()
	retired, err = retireLessonsIfEmptyQ(ctx, tx, ids)
	if err != nil {
		return 0, 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, err
	}
	return withdrawn, retired, nil
}
