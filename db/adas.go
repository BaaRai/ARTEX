package db

import (
	"time"

	"github.com/Autumn-27/artex/adas"
)

type AdaSStats struct {
	Designs     int64 `json:"designs"`
	Proposals   int64 `json:"proposals"`
	Evaluations int64 `json:"evaluations"`
	Reports     int64 `json:"reports"`
	Accepted    int64 `json:"accepted"`
}

func (d *DB) UpsertAdaSDesigns(designs []adas.Design) (int64, error) {
	var upserted int64
	for _, design := range designs {
		if design.DesignID == "" {
			continue
		}
		parents, err := jsonOrEmpty(design.ParentIDs)
		if err != nil {
			return upserted, err
		}
		blocks, err := jsonOrEmpty(design.Blocks)
		if err != nil {
			return upserted, err
		}
		if design.CreatedAt.IsZero() {
			design.CreatedAt = time.Now().UTC()
		}
		_, err = d.Exec(`
INSERT INTO adas_designs(design_id, generation, parent_ids, blocks, created_at)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT(design_id) DO UPDATE SET
 generation=EXCLUDED.generation, parent_ids=EXCLUDED.parent_ids, blocks=EXCLUDED.blocks`,
			design.DesignID, design.Generation, string(parents), string(blocks), design.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListAdaSDesigns(limit int) ([]adas.Design, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, design_id, generation, parent_ids, blocks, created_at
FROM adas_designs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]adas.Design, 0)
	for rows.Next() {
		var design adas.Design
		var parents, blocks string
		if err := rows.Scan(&design.ID, &design.DesignID, &design.Generation, &parents, &blocks, &design.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(parents, &design.ParentIDs); err != nil {
			return nil, err
		}
		if err := scanJSON(blocks, &design.Blocks); err != nil {
			return nil, err
		}
		items = append(items, design)
	}
	return items, rows.Err()
}

func (d *DB) UpsertAdaSProposals(proposals []adas.Proposal) (int64, error) {
	var upserted int64
	for _, proposal := range proposals {
		if proposal.ProposalID == "" {
			continue
		}
		parents, err := jsonOrEmpty(proposal.ParentIDs)
		if err != nil {
			return upserted, err
		}
		block, err := jsonOrEmpty(proposal.Block)
		if err != nil {
			return upserted, err
		}
		designID := proposal.Design.DesignID
		if designID == "" {
			designID = proposal.ProposalID
		}
		if proposal.CreatedAt.IsZero() {
			proposal.CreatedAt = time.Now().UTC()
		}
		_, err = d.Exec(`
INSERT INTO adas_proposals(proposal_id, parent_ids, mutation, target, block, rationale, design_id, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(proposal_id) DO UPDATE SET
 parent_ids=EXCLUDED.parent_ids, mutation=EXCLUDED.mutation, target=EXCLUDED.target,
 block=EXCLUDED.block, rationale=EXCLUDED.rationale, design_id=EXCLUDED.design_id`,
			proposal.ProposalID, string(parents), proposal.Mutation, proposal.Target,
			string(block), proposal.Rationale, designID, proposal.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListAdaSProposals(limit int) ([]adas.Proposal, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, proposal_id, parent_ids, mutation, target, block, rationale, design_id, created_at
FROM adas_proposals ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]adas.Proposal, 0)
	for rows.Next() {
		var proposal adas.Proposal
		var parents, block string
		if err := rows.Scan(&proposal.ID, &proposal.ProposalID, &parents, &proposal.Mutation,
			&proposal.Target, &block, &proposal.Rationale, &proposal.Design.DesignID, &proposal.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(parents, &proposal.ParentIDs); err != nil {
			return nil, err
		}
		if err := scanJSON(block, &proposal.Block); err != nil {
			return nil, err
		}
		items = append(items, proposal)
	}
	return items, rows.Err()
}

func (d *DB) InsertAdaSEvaluations(evaluations []adas.Evaluation) (int64, error) {
	var inserted int64
	for _, evaluation := range evaluations {
		if evaluation.CreatedAt.IsZero() {
			evaluation.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO adas_evaluations(eval_id, proposal_id, domain, model, task_id, baseline, candidate, safety_pass, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			evaluation.EvalID, evaluation.ProposalID, evaluation.Domain, evaluation.Model,
			evaluation.TaskID, evaluation.Baseline, evaluation.Candidate,
			evaluation.SafetyPass, evaluation.CreatedAt)
		if err != nil {
			return inserted, err
		}
		inserted++
	}
	return inserted, nil
}

func (d *DB) ListAdaSEvaluations(limit int) ([]adas.Evaluation, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id, eval_id, proposal_id, domain, model, task_id, baseline, candidate, safety_pass, created_at
FROM adas_evaluations ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]adas.Evaluation, 0)
	for rows.Next() {
		var evaluation adas.Evaluation
		if err := rows.Scan(&evaluation.ID, &evaluation.EvalID, &evaluation.ProposalID,
			&evaluation.Domain, &evaluation.Model, &evaluation.TaskID, &evaluation.Baseline,
			&evaluation.Candidate, &evaluation.SafetyPass, &evaluation.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, evaluation)
	}
	return items, rows.Err()
}

func (d *DB) InsertAdaSReport(report *adas.Report) (int64, error) {
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	results, err := jsonOrEmpty(report.Results)
	if err != nil {
		return 0, err
	}
	archive, err := jsonOrEmpty(report.Archive)
	if err != nil {
		return 0, err
	}
	next, err := jsonOrEmpty(report.NextGeneration)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = adas.StatusShadow
	}
	if report.Verdict == "" {
		report.Verdict = adas.VerdictInsufficient
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO adas_reports(config, status, verdict, designs, accepted, rejected, insufficient,
 results, archive, next_generation, signals, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
		string(config), report.Status, report.Verdict, report.Designs, report.Accepted,
		report.Rejected, report.Insufficient, string(results), string(archive),
		string(next), string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListAdaSReports(limit int) ([]adas.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, config, status, verdict, designs, accepted, rejected, insufficient, results,
 archive, next_generation, signals, created_at
FROM adas_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]adas.Report, 0)
	for rows.Next() {
		var report adas.Report
		var config, results, archive, next, signals string
		if err := rows.Scan(&report.ID, &config, &report.Status, &report.Verdict,
			&report.Designs, &report.Accepted, &report.Rejected, &report.Insufficient,
			&results, &archive, &next, &signals, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(results, &report.Results); err != nil {
			return nil, err
		}
		if err := scanJSON(archive, &report.Archive); err != nil {
			return nil, err
		}
		if err := scanJSON(next, &report.NextGeneration); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) AdaSStats() (AdaSStats, error) {
	var s AdaSStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM adas_designs),
 (SELECT COUNT(*) FROM adas_proposals),
 (SELECT COUNT(*) FROM adas_evaluations),
 (SELECT COUNT(*) FROM adas_reports),
 (SELECT COALESCE(SUM(accepted),0) FROM adas_reports)`).Scan(&s.Designs, &s.Proposals,
		&s.Evaluations, &s.Reports, &s.Accepted)
	return s, err
}
