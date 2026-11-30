package db

import (
	"time"

	"github.com/Autumn-27/artex/lats"
)

type LatsStats struct {
	Nodes       int64 `json:"nodes"`
	Feedback    int64 `json:"feedback"`
	Reports     int64 `json:"reports"`
	Evaluations int64 `json:"evaluations"`
	Visits      int64 `json:"visits"`
}

func (d *DB) UpsertLatsNodes(nodes []lats.Node, searchID string) (int64, error) {
	if searchID == "" {
		searchID = "lats-report"
	}
	var upserted int64
	for _, node := range nodes {
		if node.ID == "" {
			continue
		}
		if node.CreatedAt.IsZero() {
			node.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO lats_nodes(search_id,node_id,parent_id,kind,thought,action,reflection,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(node_id) DO UPDATE SET
 search_id=EXCLUDED.search_id, parent_id=EXCLUDED.parent_id, kind=EXCLUDED.kind,
 thought=EXCLUDED.thought, action=EXCLUDED.action, reflection=EXCLUDED.reflection`,
			searchID, node.ID, node.ParentID, node.Kind, node.Thought, node.Action,
			node.Reflection, node.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListLatsNodes(limit int) ([]lats.Node, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id,node_id,parent_id,kind,thought,action,reflection,created_at
FROM lats_nodes ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]lats.Node, 0)
	for rows.Next() {
		var node lats.Node
		var dbID int64
		if err := rows.Scan(&dbID, &node.ID, &node.ParentID, &node.Kind, &node.Thought,
			&node.Action, &node.Reflection, &node.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, node)
	}
	return items, rows.Err()
}

func (d *DB) UpsertLatsFeedback(feedback []lats.Feedback, searchID string) (int64, error) {
	if searchID == "" {
		searchID = "lats-report"
	}
	var upserted int64
	for _, item := range feedback {
		if item.ID == "" {
			continue
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO lats_feedback(feedback_id,search_id,node_id,outcome,score,evidence,reflection,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(feedback_id) DO UPDATE SET
 search_id=EXCLUDED.search_id, node_id=EXCLUDED.node_id, outcome=EXCLUDED.outcome,
 score=EXCLUDED.score, evidence=EXCLUDED.evidence, reflection=EXCLUDED.reflection`,
			item.ID, searchID, item.NodeID, item.Outcome, item.Score, item.Evidence,
			item.Reflection, item.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListLatsFeedback(limit int) ([]lats.Feedback, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id,feedback_id,node_id,outcome,score,evidence,reflection,created_at
FROM lats_feedback ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]lats.Feedback, 0)
	for rows.Next() {
		var item lats.Feedback
		var dbID int64
		if err := rows.Scan(&dbID, &item.ID, &item.NodeID, &item.Outcome, &item.Score,
			&item.Evidence, &item.Reflection, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) InsertLatsReport(report *lats.Report) (int64, error) {
	if report.SearchID == "" {
		report.SearchID = "lats-report"
	}
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	selectedPath, err := jsonOrEmpty(report.SelectedPath)
	if err != nil {
		return 0, err
	}
	bestPath, err := jsonOrEmpty(report.BestPath)
	if err != nil {
		return 0, err
	}
	evaluations, err := jsonOrEmpty(report.Evaluations)
	if err != nil {
		return 0, err
	}
	visits, err := jsonOrEmpty(report.Visits)
	if err != nil {
		return 0, err
	}
	backpropagation, err := jsonOrEmpty(report.Backpropagation)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = lats.StatusShadow
	}
	if report.Verdict == "" {
		report.Verdict = lats.VerdictInsufficient
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO lats_reports(search_id,task,config,status,verdict,best_node_id,best_value,nodes,feedbacks,
 selected_path,best_path,evaluations,visits,backpropagation,signals,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) RETURNING id`,
		report.SearchID, report.Task, string(config), report.Status, report.Verdict,
		report.BestNodeID, report.BestValue, report.Nodes, report.Feedbacks,
		string(selectedPath), string(bestPath), string(evaluations), string(visits),
		string(backpropagation), string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListLatsReports(limit int) ([]lats.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id,search_id,task,config,status,verdict,best_node_id,best_value,nodes,feedbacks,
 selected_path,best_path,evaluations,visits,backpropagation,signals,created_at
FROM lats_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]lats.Report, 0)
	for rows.Next() {
		var report lats.Report
		var config, selectedPath, bestPath, evaluations, visits, backpropagation, signals string
		if err := rows.Scan(&report.ID, &report.SearchID, &report.Task, &config, &report.Status,
			&report.Verdict, &report.BestNodeID, &report.BestValue, &report.Nodes, &report.Feedbacks,
			&selectedPath, &bestPath, &evaluations, &visits, &backpropagation, &signals,
			&report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(selectedPath, &report.SelectedPath); err != nil {
			return nil, err
		}
		if err := scanJSON(bestPath, &report.BestPath); err != nil {
			return nil, err
		}
		if err := scanJSON(evaluations, &report.Evaluations); err != nil {
			return nil, err
		}
		if err := scanJSON(visits, &report.Visits); err != nil {
			return nil, err
		}
		if err := scanJSON(backpropagation, &report.Backpropagation); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) LatsStats() (LatsStats, error) {
	var s LatsStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM lats_nodes),
 (SELECT COUNT(*) FROM lats_feedback),
 (SELECT COUNT(*) FROM lats_reports),
 (SELECT COALESCE(SUM(jsonb_array_length(evaluations)),0) FROM lats_reports),
 (SELECT COALESCE(SUM(jsonb_array_length(visits)),0) FROM lats_reports)`).Scan(&s.Nodes,
		&s.Feedback, &s.Reports, &s.Evaluations, &s.Visits)
	return s, err
}
