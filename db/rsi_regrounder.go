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

// RegroundStaleLessons re-grounds the lesson store against the findings it rests
// on. A live finding-source evidence row is handled by where its finding now
// stands:
//
//   - Drifted (the finding still exists but its evidence_version has moved past
//     the version the row was grounded on): the row is re-grounded in place —
//     grounded_evidence_version is advanced to the finding's current version. The
//     finding still supports the lesson. A version bump comes only from a
//     traffic-evidence edit (bumpEvidenceVersionTx), which never changes the
//     finding's disposition; every disposition or retest change re-runs extraction
//     in the same transaction, so a live drifted row can never reflect a flipped
//     disposition. Withdrawing a drifted row here would strand a still-valid
//     lesson at 'retired' with nothing to re-ground it, because the traffic edit
//     that caused the drift does not trigger extraction. (Earlier revisions
//     withdrew+retired drifted rows on the assumption extraction would re-add
//     them; it does not for a traffic-only edit, so that was silent data loss.)
//   - Orphaned (the finding row no longer exists): the row is withdrawn and any
//     lesson left with no live evidence is retired. Extraction can never re-add a
//     gone finding's evidence, so retiring is terminal and correct here.
//
// Non-finding evidence (retest, dream) is never touched. The whole pass holds
// findingEvidenceLockKey — the same transaction-scoped advisory lock every
// evidence mutator takes via WithEvidenceTx — so it never interleaves with
// extraction (which locks lesson rows then evidence rows) in the inverse order
// and deadlocks (40P01). Returns rows re-grounded, rows withdrawn, lessons
// retired.
func (d *DB) RegroundStaleLessons(ctx context.Context) (regrounded int, withdrawn int, retired int, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, err
	}
	defer tx.Rollback()

	// Serialize with extraction/retests/traffic edits, which all hold this lock
	// via WithEvidenceTx. Without it the regrounder (evidence rows → lesson rows)
	// races extraction (lesson rows → evidence rows) in the inverse order.
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
		return 0, 0, 0, err
	}

	// Drifted: finding present, version moved — re-ground in place. IS DISTINCT
	// FROM so a NULL grounded_evidence_version is treated as drifted (re-grounded
	// to the current version) rather than silently skipped.
	rg, err := tx.ExecContext(ctx, `
		UPDATE rsi_lesson_evidence e
		SET grounded_evidence_version=f.evidence_version
		FROM findings f
		WHERE e.withdrawn_at IS NULL
		  AND e.source_kind='finding'
		  AND f.id=e.source_id
		  AND f.evidence_version IS DISTINCT FROM e.grounded_evidence_version`)
	if err != nil {
		return 0, 0, 0, err
	}
	n, err := rg.RowsAffected()
	if err != nil {
		return 0, 0, 0, err
	}
	regrounded = int(n)

	// Orphaned: finding gone — withdraw, then retire now-empty lessons.
	rows, err := tx.QueryContext(ctx, `
		UPDATE rsi_lesson_evidence e
		SET withdrawn_at=now()
		WHERE e.withdrawn_at IS NULL
		  AND e.source_kind='finding'
		  AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.id=e.source_id)
		RETURNING e.lesson_id`)
	if err != nil {
		return 0, 0, 0, err
	}
	// One RETURNING row per withdrawn evidence row. withdrawn counts rows (a
	// lesson can lose several at once); ids are the distinct lessons to re-check.
	seen := map[int64]bool{}
	var ids []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return 0, 0, 0, err
		}
		withdrawn++
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, 0, 0, err
	}
	rows.Close()
	retired, err = retireLessonsIfEmptyQ(ctx, tx, ids)
	if err != nil {
		return 0, 0, 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, 0, err
	}
	return regrounded, withdrawn, retired, nil
}
