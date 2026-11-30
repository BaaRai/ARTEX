package db

import (
	"encoding/json"
	"time"
)

type HarnessProposal struct {
	ID            int64     `json:"id"`
	TaskID        string    `json:"task_id"`
	SourceInsight string    `json:"source_insight"`
	Surface       string    `json:"surface"`
	TargetID      string    `json:"target_id"`
	Cue           string    `json:"cue"`
	Action        string    `json:"action"`
	Evidence      []string  `json:"evidence"`
	Patch         string    `json:"patch"`
	ExpectedGain  float64   `json:"expected_gain"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
}

type HarnessProbeRun struct {
	ID             int64     `json:"id"`
	ProposalID     int64     `json:"proposal_id"`
	SampleCount    int       `json:"sample_count"`
	BaselineScore  float64   `json:"baseline_score"`
	CandidateScore float64   `json:"candidate_score"`
	DeltaScore     float64   `json:"delta_score"`
	SafetyFailed   bool      `json:"safety_failed"`
	Passed         bool      `json:"passed"`
	MinDelta       float64   `json:"min_delta"`
	CreatedAt      time.Time `json:"created_at"`
}

type HarnessBundle struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	ProposalIDs []int64    `json:"proposal_ids"`
	Diff        string     `json:"diff"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	ApprovedAt  *time.Time `json:"approved_at,omitempty"`
	AdoptedAt   *time.Time `json:"adopted_at,omitempty"`
	RejectedAt  *time.Time `json:"rejected_at,omitempty"`
}

type HarnessStats struct {
	Proposals int64 `json:"proposals"`
	Probes    int64 `json:"probes"`
	Bundles   int64 `json:"bundles"`
	Shadow    int64 `json:"shadow"`
	Approved  int64 `json:"approved"`
	Adopted   int64 `json:"adopted"`
}

func (d *DB) InsertHarnessProposal(p *HarnessProposal) (int64, error) {
	evidence, err := json.Marshal(p.Evidence)
	if err != nil {
		return 0, err
	}
	if p.Evidence == nil {
		evidence = []byte("[]")
	}
	if p.Status == "" {
		p.Status = "candidate"
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO harness_proposals(task_id, source_insight, surface, target_id, cue, action,
 evidence, patch, expected_gain, status)
VALUES (NULLIF($1,''),NULLIF($2,''),$3,NULLIF($4,''),$5,$6,$7,$8,$9,NULLIF($10,''))
RETURNING id`, p.TaskID, p.SourceInsight, p.Surface, p.TargetID, p.Cue, p.Action,
		string(evidence), p.Patch, p.ExpectedGain, p.Status).Scan(&id)
	return id, err
}

func (d *DB) ListHarnessProposals(limit int) ([]HarnessProposal, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, COALESCE(task_id,''), COALESCE(source_insight,''), surface, COALESCE(target_id,''),
 cue, action, evidence, patch, expected_gain, COALESCE(status,''), created_at
FROM harness_proposals ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]HarnessProposal, 0)
	for rows.Next() {
		var p HarnessProposal
		var evidence string
		if err := rows.Scan(&p.ID, &p.TaskID, &p.SourceInsight, &p.Surface, &p.TargetID, &p.Cue, &p.Action,
			&evidence, &p.Patch, &p.ExpectedGain, &p.Status, &p.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(evidence), &p.Evidence); err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, rows.Err()
}

func (d *DB) SetHarnessProposalStatus(id int64, status string) error {
	_, err := d.Exec(`UPDATE harness_proposals SET status=$2 WHERE id=$1`, id, status)
	return err
}

func (d *DB) InsertHarnessProbeRun(r *HarnessProbeRun) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO harness_probe_runs(proposal_id, sample_count, baseline_score, candidate_score,
 delta_score, safety_failed, passed, min_delta)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		r.ProposalID, r.SampleCount, r.BaselineScore, r.CandidateScore, r.DeltaScore,
		r.SafetyFailed, r.Passed, r.MinDelta).Scan(&id)
	return id, err
}

func (d *DB) ListHarnessProbeRuns(proposalID int64) ([]HarnessProbeRun, error) {
	rows, err := d.Query(`
SELECT id, proposal_id, sample_count, baseline_score, candidate_score, delta_score,
 safety_failed, passed, min_delta, created_at
FROM harness_probe_runs WHERE proposal_id=$1 ORDER BY id DESC`, proposalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]HarnessProbeRun, 0)
	for rows.Next() {
		var r HarnessProbeRun
		if err := rows.Scan(&r.ID, &r.ProposalID, &r.SampleCount, &r.BaselineScore, &r.CandidateScore,
			&r.DeltaScore, &r.SafetyFailed, &r.Passed, &r.MinDelta, &r.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, r)
	}
	return items, rows.Err()
}

func (d *DB) UpsertHarnessBundle(b *HarnessBundle) (int64, error) {
	ids, err := json.Marshal(b.ProposalIDs)
	if err != nil {
		return 0, err
	}
	if b.ProposalIDs == nil {
		ids = []byte("[]")
	}
	if b.Status == "" {
		b.Status = "shadow"
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO harness_bundles(name, proposal_ids, diff, status)
VALUES ($1,$2,$3,NULLIF($4,''))
ON CONFLICT(id) DO UPDATE SET
 name=EXCLUDED.name, proposal_ids=EXCLUDED.proposal_ids, diff=EXCLUDED.diff, status=EXCLUDED.status
RETURNING id`, b.Name, string(ids), b.Diff, b.Status).Scan(&id)
	if err != nil {
		return 0, err
	}
	b.ID = id
	return id, nil
}

func (d *DB) ListHarnessBundles(limit int) ([]HarnessBundle, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, name, proposal_ids, diff, COALESCE(status,''), created_at, approved_at, adopted_at, rejected_at
FROM harness_bundles ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]HarnessBundle, 0)
	for rows.Next() {
		var b HarnessBundle
		var ids string
		if err := rows.Scan(&b.ID, &b.Name, &ids, &b.Diff, &b.Status, &b.CreatedAt,
			&b.ApprovedAt, &b.AdoptedAt, &b.RejectedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(ids), &b.ProposalIDs); err != nil {
			return nil, err
		}
		items = append(items, b)
	}
	return items, rows.Err()
}

func (d *DB) SetHarnessBundleStatus(id int64, status string) error {
	column := "rejected_at"
	switch status {
	case "approved":
		column = "approved_at"
	case "adopted":
		column = "adopted_at"
	}
	_, err := d.Exec(`
UPDATE harness_bundles
SET status=$2, `+column+`=now()
WHERE id=$1`, id, status)
	return err
}

func (d *DB) HarnessStats() (HarnessStats, error) {
	var s HarnessStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM harness_proposals),
 (SELECT COUNT(*) FROM harness_probe_runs),
 (SELECT COUNT(*) FROM harness_bundles),
 (SELECT COUNT(*) FROM harness_bundles WHERE status='shadow'),
 (SELECT COUNT(*) FROM harness_bundles WHERE status='approved'),
 (SELECT COUNT(*) FROM harness_bundles WHERE status='adopted')`).Scan(&s.Proposals, &s.Probes, &s.Bundles, &s.Shadow, &s.Approved, &s.Adopted)
	return s, err
}
