package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/Autumn-27/artex/qaiqrt"
)

func qrtJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func qrtInt64Array(raw []byte) []int64 {
	var out []int64
	_ = json.Unmarshal(raw, &out)
	return out
}

func qrtStringArray(raw []byte) []string {
	var out []string
	_ = json.Unmarshal(raw, &out)
	return out
}

func qrtEvidence(raw []byte) []qaiqrt.EvidenceRef {
	var out []qaiqrt.EvidenceRef
	_ = json.Unmarshal(raw, &out)
	return out
}

func qrtPQC(raw []byte) []qaiqrt.PQCEntry {
	var out []qaiqrt.PQCEntry
	_ = json.Unmarshal(raw, &out)
	return out
}

func (d *DB) SaveQRTGraph(g *qaiqrt.Graph) (int64, error) {
	if g == nil {
		return 0, fmt.Errorf("graph is nil")
	}
	var explorationID sql.NullInt64
	_ = d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, g.TaskID).Scan(&explorationID)
	scope, summary := qrtJSON(g.Scope), qrtJSON(g.Summary)
	id := g.ID
	if id > 0 {
		_, err := d.Exec(`UPDATE qrt_graphs SET exploration_id=$1,scope=$2::jsonb,summary=$3::jsonb WHERE id=$4 AND task_id=$5`,
			nullInt(explorationID), scope, summary, id, g.TaskID)
		if err != nil {
			return 0, err
		}
	} else {
		if err := d.QueryRow(`INSERT INTO qrt_graphs(task_id,exploration_id,scope,summary) VALUES($1,$2,$3::jsonb,$4::jsonb) RETURNING id`,
			g.TaskID, nullInt(explorationID), scope, summary).Scan(&id); err != nil {
			return 0, err
		}
	}
	for _, key := range sortedQRTNodeKeys(g.Nodes) {
		n := g.Nodes[key]
		_, err := d.Exec(`
INSERT INTO qrt_nodes(graph_id,node_key,kind,label,payload,pqc,score,evidence,asset_ids,exploration_node_id)
VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8::jsonb,$9::jsonb,$10)
ON CONFLICT(graph_id,node_key) DO UPDATE SET
 kind=EXCLUDED.kind,label=EXCLUDED.label,payload=EXCLUDED.payload,pqc=EXCLUDED.pqc,
 score=EXCLUDED.score,evidence=EXCLUDED.evidence,asset_ids=EXCLUDED.asset_ids,
 exploration_node_id=EXCLUDED.exploration_node_id`,
			id, n.Key, n.Kind, n.Label, qrtJSON(n.Payload), qrtJSON(n.PQC), n.Score,
			qrtJSON(n.Evidence), qrtJSON(n.AssetIDs), nullInt64(n.ExplorationNodeID))
		if err != nil {
			return 0, err
		}
	}
	for _, e := range g.Edges {
		_, err := d.Exec(`
INSERT INTO qrt_edges(graph_id,src_key,dst_key,rel,weight,evidence)
VALUES($1,$2,$3,$4,$5,$6::jsonb)
ON CONFLICT(graph_id,src_key,dst_key,rel) DO UPDATE SET
 weight=EXCLUDED.weight,evidence=EXCLUDED.evidence`,
			id, e.From, e.To, e.Rel, e.Weight, qrtJSON(e.Evidence))
		if err != nil {
			return 0, err
		}
	}
	return id, nil
}

func (d *DB) LoadQRTGraph(id, taskID int64) (*qaiqrt.Graph, error) {
	g := &qaiqrt.Graph{ID: id, TaskID: taskID, Nodes: map[string]*qaiqrt.Node{}}
	var scope, summary []byte
	err := d.QueryRow(`SELECT task_id,scope,summary FROM qrt_graphs WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID).
		Scan(&g.TaskID, &scope, &summary)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	_ = json.Unmarshal(scope, &g.Scope)
	_ = json.Unmarshal(summary, &g.Summary)
	rows, err := d.Query(`
SELECT node_key,kind,label,payload,pqc,score,evidence,asset_ids,COALESCE(exploration_node_id,0)
FROM qrt_nodes WHERE graph_id=$1 ORDER BY node_key`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var (
			n                  qaiqrt.Node
			payload, pqc       []byte
			evidence, assetIDs []byte
			explorationNodeID  int64
		)
		if err := rows.Scan(&n.Key, &n.Kind, &n.Label, &payload, &pqc, &n.Score, &evidence, &assetIDs, &explorationNodeID); err != nil {
			rows.Close()
			return nil, err
		}
		n.Payload = map[string]any{}
		_ = json.Unmarshal(payload, &n.Payload)
		n.PQC = qrtPQC(pqc)
		n.Evidence = qrtEvidence(evidence)
		n.AssetIDs = qrtInt64Array(assetIDs)
		n.ExplorationNodeID = explorationNodeID
		g.Nodes[n.Key] = &n
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	rows, err = d.Query(`SELECT src_key,dst_key,rel,weight,evidence FROM qrt_edges WHERE graph_id=$1 ORDER BY src_key,rel,dst_key`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e qaiqrt.Edge
		var evidence []byte
		if err := rows.Scan(&e.From, &e.To, &e.Rel, &e.Weight, &evidence); err != nil {
			rows.Close()
			return nil, err
		}
		e.Evidence = qrtEvidence(evidence)
		g.Edges = append(g.Edges, e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	return g, nil
}

func (d *DB) ListQRTGraphs(taskID int64) ([]qaiqrt.GraphSummary, error) {
	rows, err := d.Query(`
SELECT id,task_id,created_at,summary FROM qrt_graphs
WHERE $1<=0 OR task_id=$1 ORDER BY created_at DESC,id DESC LIMIT 200`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []qaiqrt.GraphSummary
	for rows.Next() {
		var s qaiqrt.GraphSummary
		var created time.Time
		var summary []byte
		if err := rows.Scan(&s.ID, &s.TaskID, &created, &summary); err != nil {
			return nil, err
		}
		s.CreatedAt = created.UTC().Format(time.RFC3339)
		_ = json.Unmarshal(summary, &s.Summary)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) SaveQRTRun(r *qaiqrt.RunResult) (int64, error) {
	if r == nil {
		return 0, fmt.Errorf("run is nil")
	}
	selected := qrtJSON(r.Selected)
	score := qrtJSON(r.Score)
	id := r.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE qrt_runs SET graph_id=$1,task_id=$2,mode=$3,vendor=$4,backend=$5,solver=$6,
 problem=$7::jsonb,result=$8::jsonb,selected=$9::jsonb,warning=$10,score=$11::jsonb WHERE id=$12`,
			r.GraphID, r.TaskID, r.Mode, r.Vendor, r.Backend, r.Solver,
			string(defaultJSON(r.Problem)), string(defaultJSON(r.Result)), selected, r.Warning, score, id)
		if err != nil {
			return 0, err
		}
		if _, err := d.Exec(`DELETE FROM qrt_candidates WHERE run_id=$1`, id); err != nil {
			return 0, err
		}
	} else {
		if err := d.QueryRow(`
INSERT INTO qrt_runs(graph_id,task_id,mode,vendor,backend,solver,problem,result,selected,warning,score)
VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10,$11::jsonb) RETURNING id`,
			r.GraphID, r.TaskID, r.Mode, r.Vendor, r.Backend, r.Solver,
			string(defaultJSON(r.Problem)), string(defaultJSON(r.Result)), selected, r.Warning, score).Scan(&id); err != nil {
			return 0, err
		}
	}
	for _, c := range r.Candidates {
		_, err := d.Exec(`
INSERT INTO qrt_candidates(run_id,candidate_key,title,summary,benefit,cost,score_value,asset_ids,algorithm_ids,evidence,intent,nist,priority,selected)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11,$12::jsonb,$13,$14)`,
			id, c.Key, c.Title, c.Summary, c.Benefit, c.Cost, c.Score,
			qrtJSON(c.AssetIDs), qrtJSON(c.AlgorithmIDs), qrtJSON(c.Evidence),
			c.Intent, qrtJSON(c.NIST), c.Priority, c.Selected)
		if err != nil {
			return 0, err
		}
	}
	return id, nil
}

func (d *DB) LoadQRTRun(id, taskID int64) (*qaiqrt.RunResult, error) {
	r := &qaiqrt.RunResult{ID: id}
	var (
		problem, result, selected, score []byte
		created                          time.Time
	)
	err := d.QueryRow(`
SELECT id,graph_id,task_id,mode,vendor,backend,solver,problem,result,selected,warning,score,created_at
FROM qrt_runs WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID).
		Scan(&r.ID, &r.GraphID, &r.TaskID, &r.Mode, &r.Vendor, &r.Backend, &r.Solver,
			&problem, &result, &selected, &r.Warning, &score, &created)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	r.Problem = append(json.RawMessage(nil), problem...)
	r.Result = append(json.RawMessage(nil), result...)
	r.Selected = qrtStringArray(selected)
	_ = json.Unmarshal(score, &r.Score)
	r.CreatedAt = created.UTC().Format(time.RFC3339)
	rows, err := d.Query(`
SELECT candidate_key,title,summary,benefit,cost,score_value,asset_ids,algorithm_ids,evidence,intent,nist,priority,selected
FROM qrt_candidates WHERE run_id=$1 ORDER BY selected DESC,score_value DESC,candidate_key`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c qaiqrt.Candidate
		var assetIDs, algorithmIDs, evidence, nist []byte
		if err := rows.Scan(&c.Key, &c.Title, &c.Summary, &c.Benefit, &c.Cost, &c.Score,
			&assetIDs, &algorithmIDs, &evidence, &c.Intent, &nist, &c.Priority, &c.Selected); err != nil {
			return nil, err
		}
		c.AssetIDs = qrtInt64Array(assetIDs)
		c.AlgorithmIDs = qrtStringArray(algorithmIDs)
		c.Evidence = qrtEvidence(evidence)
		_ = json.Unmarshal(nist, &c.NIST)
		r.Candidates = append(r.Candidates, c)
	}
	return r, rows.Err()
}

func (d *DB) ListQRTRuns(taskID int64) ([]qaiqrt.RunSummary, error) {
	rows, err := d.Query(`
SELECT r.id,r.graph_id,r.task_id,r.mode,r.vendor,r.solver,
 (SELECT count(*) FROM qrt_candidates c WHERE c.run_id=r.id AND c.selected),r.created_at
FROM qrt_runs r WHERE $1<=0 OR r.task_id=$1 ORDER BY r.created_at DESC,r.id DESC LIMIT 200`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []qaiqrt.RunSummary
	for rows.Next() {
		var s qaiqrt.RunSummary
		var created time.Time
		if err := rows.Scan(&s.ID, &s.GraphID, &s.TaskID, &s.Mode, &s.Vendor, &s.Solver, &s.Selected, &created); err != nil {
			return nil, err
		}
		s.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) SaveQDT(q *qaiqrt.QDTRun) (int64, error) {
	if q == nil {
		return 0, fmt.Errorf("qdt run is nil")
	}
	id := q.ID
	horizons, summary := qrtJSON(q.Horizons), qrtJSON(q.Summary)
	if id > 0 {
		_, err := d.Exec(`
UPDATE qrt_qdt_runs SET graph_id=$1,qrt_run_id=$2,task_id=$3,horizons=$4::jsonb,summary=$5::jsonb,warning=$6
WHERE id=$7`,
			q.GraphID, nullInt64(q.QRTRunID), q.TaskID, horizons, summary, q.Warning, id)
		if err != nil {
			return 0, err
		}
		if _, err := d.Exec(`DELETE FROM qrt_qdt_entries WHERE qdt_run_id=$1`, id); err != nil {
			return 0, err
		}
	} else {
		if err := d.QueryRow(`
INSERT INTO qrt_qdt_runs(graph_id,qrt_run_id,task_id,horizons,summary,warning)
VALUES($1,$2,$3,$4::jsonb,$5::jsonb,$6) RETURNING id`,
			q.GraphID, nullInt64(q.QRTRunID), q.TaskID, horizons, summary, q.Warning).Scan(&id); err != nil {
			return 0, err
		}
	}
	for _, e := range q.Entries {
		_, err := d.Exec(`
 INSERT INTO qrt_qdt_entries(
  qdt_run_id,entry_key,rule_id,algorithm,asset_ids,evidence,retention_years,half_life_years,
  decrypt_by_year,safe_until_year,migration_deadline_year,lead_time_months,risk_now,
  risk_at_retention,migration_cost,window_status,exposure_status,evidence_confidence,
  criticality,owner,third_party,priority_score,migration_wave,replacement,nist,horizon_details)
VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25::jsonb,$26::jsonb)`,
			id, e.Key, e.RuleID, e.Algorithm, qrtJSON(e.AssetIDs), qrtJSON(e.Evidence),
			e.RetentionYears, e.CryptoHalfLifeYears, e.DecryptByYear, e.SafeUntilYear,
			e.MigrationDeadlineYear, e.LeadTimeMonths, e.RiskNow, e.RiskAtRetention,
			e.MigrationCost, e.WindowStatus, e.ExposureStatus, e.EvidenceConfidence,
			e.Criticality, e.Owner, e.ThirdParty, e.PriorityScore, e.MigrationWave,
			e.Replacement, qrtJSON(e.NIST), qrtJSON(e.HorizonDetails))
		if err != nil {
			return 0, err
		}
	}
	return id, nil
}

func (d *DB) LoadQDT(id, taskID int64) (*qaiqrt.QDTRun, error) {
	q := &qaiqrt.QDTRun{ID: id}
	var horizons, summary []byte
	var qrtRunID sql.NullInt64
	var created time.Time
	err := d.QueryRow(`
SELECT id,graph_id,qrt_run_id,task_id,horizons,summary,warning,created_at
FROM qrt_qdt_runs WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID).
		Scan(&q.ID, &q.GraphID, &qrtRunID, &q.TaskID, &horizons, &summary, &q.Warning, &created)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	if qrtRunID.Valid {
		q.QRTRunID = qrtRunID.Int64
	}
	_ = json.Unmarshal(horizons, &q.Horizons)
	_ = json.Unmarshal(summary, &q.Summary)
	q.CreatedAt = created.UTC().Format(time.RFC3339)
	rows, err := d.Query(`
SELECT entry_key,rule_id,algorithm,asset_ids,evidence,retention_years,half_life_years,
 decrypt_by_year,safe_until_year,migration_deadline_year,lead_time_months,risk_now,
 risk_at_retention,migration_cost,window_status,exposure_status,evidence_confidence,
 criticality,owner,third_party,priority_score,migration_wave,replacement,nist,horizon_details
FROM qrt_qdt_entries WHERE qdt_run_id=$1 ORDER BY risk_at_retention DESC,entry_key`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e qaiqrt.QDTEntry
		var assetIDs, evidence, nist, details []byte
		if err := rows.Scan(&e.Key, &e.RuleID, &e.Algorithm, &assetIDs, &evidence,
			&e.RetentionYears, &e.CryptoHalfLifeYears, &e.DecryptByYear, &e.SafeUntilYear,
			&e.MigrationDeadlineYear, &e.LeadTimeMonths, &e.RiskNow, &e.RiskAtRetention,
			&e.MigrationCost, &e.WindowStatus, &e.ExposureStatus, &e.EvidenceConfidence,
			&e.Criticality, &e.Owner, &e.ThirdParty, &e.PriorityScore, &e.MigrationWave,
			&e.Replacement, &nist, &details); err != nil {
			return nil, err
		}
		e.AssetIDs = qrtInt64Array(assetIDs)
		e.Evidence = qrtEvidence(evidence)
		_ = json.Unmarshal(nist, &e.NIST)
		_ = json.Unmarshal(details, &e.HorizonDetails)
		q.Entries = append(q.Entries, e)
	}
	return q, rows.Err()
}

func (d *DB) ListQDT(taskID int64) ([]qaiqrt.QDTSummary, error) {
	rows, err := d.Query(`
SELECT id,graph_id,COALESCE(qrt_run_id,0),task_id,created_at,
 COALESCE(summary->>'avg_risk','0')::float8,
 COALESCE(summary->>'urgent','0')::int,
 COALESCE(summary->>'closed','0')::int
FROM qrt_qdt_runs WHERE $1<=0 OR task_id=$1 ORDER BY created_at DESC,id DESC LIMIT 200`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []qaiqrt.QDTSummary
	for rows.Next() {
		var s qaiqrt.QDTSummary
		var created time.Time
		if err := rows.Scan(&s.ID, &s.GraphID, &s.QRTRunID, &s.TaskID, &created, &s.AvgRisk, &s.Urgent, &s.Closed); err != nil {
			return nil, err
		}
		s.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) SaveDynamicRun(r *qaiqrt.DynamicRun) (int64, error) {
	if r == nil {
		return 0, fmt.Errorf("dynamic run is nil")
	}
	id := r.ID
	options, periods, budget, score := qrtJSON(r.Options), qrtJSON(r.Periods), qrtJSON(r.BudgetUsed), qrtJSON(r.Score)
	problem, result := qrtJSON(r.Problem), qrtJSON(r.Result)
	if id > 0 {
		_, err := d.Exec(`
UPDATE qrt_dynamic_runs SET graph_id=$1,qrt_run_id=$2,qdt_run_id=$3,task_id=$4,
 options=$5::jsonb,periods=$6::jsonb,budget_used=$7::jsonb,score=$8::jsonb,
 solver=$9,vendor=$10,backend=$11,warning=$12,problem=$13::jsonb,result=$14::jsonb
WHERE id=$15`,
			r.GraphID, nullInt64(r.QRTRunID), nullInt64(r.QDTRunID), r.TaskID,
			options, periods, budget, score, r.Solver, r.Vendor, r.Backend, r.Warning,
			problem, result, id)
		if err != nil {
			return 0, err
		}
		if _, err := d.Exec(`DELETE FROM qrt_dynamic_entries WHERE dynamic_run_id=$1`, id); err != nil {
			return 0, err
		}
	} else {
		if err := d.QueryRow(`
INSERT INTO qrt_dynamic_runs(
 graph_id,qrt_run_id,qdt_run_id,task_id,options,periods,budget_used,score,
 solver,vendor,backend,warning,problem,result)
VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb,$8::jsonb,$9,$10,$11,$12,$13::jsonb,$14::jsonb)
RETURNING id`,
			r.GraphID, nullInt64(r.QRTRunID), nullInt64(r.QDTRunID), r.TaskID,
			options, periods, budget, score, r.Solver, r.Vendor, r.Backend, r.Warning,
			problem, result).Scan(&id); err != nil {
			return 0, err
		}
	}
	for _, e := range r.Entries {
		if _, err := d.Exec(`
INSERT INTO qrt_dynamic_entries(dynamic_run_id,candidate_key,title,period,cost,benefit,value,wave_hint)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			id, e.CandidateKey, e.Title, e.Period, e.Cost, e.Benefit, e.Value, e.WaveHint); err != nil {
			return 0, err
		}
	}
	return id, nil
}

func (d *DB) LoadDynamicRun(id, taskID int64) (*qaiqrt.DynamicRun, error) {
	r := &qaiqrt.DynamicRun{ID: id}
	var qrtRunID, qdtRunID sql.NullInt64
	var options, periods, budget, score, problem, result []byte
	var created time.Time
	err := d.QueryRow(`
SELECT id,graph_id,qrt_run_id,qdt_run_id,task_id,options,periods,budget_used,score,
 solver,vendor,backend,warning,problem,result,created_at
FROM qrt_dynamic_runs WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID).
		Scan(&r.ID, &r.GraphID, &qrtRunID, &qdtRunID, &r.TaskID,
			&options, &periods, &budget, &score, &r.Solver, &r.Vendor, &r.Backend, &r.Warning,
			&problem, &result, &created)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	if qrtRunID.Valid {
		r.QRTRunID = qrtRunID.Int64
	}
	if qdtRunID.Valid {
		r.QDTRunID = qdtRunID.Int64
	}
	_ = json.Unmarshal(options, &r.Options)
	_ = json.Unmarshal(periods, &r.Periods)
	_ = json.Unmarshal(budget, &r.BudgetUsed)
	_ = json.Unmarshal(score, &r.Score)
	r.Problem = append(json.RawMessage(nil), problem...)
	r.Result = append(json.RawMessage(nil), result...)
	r.CreatedAt = created.UTC().Format(time.RFC3339)
	rows, err := d.Query(`
SELECT candidate_key,title,period,cost,benefit,value,wave_hint
FROM qrt_dynamic_entries WHERE dynamic_run_id=$1 ORDER BY period,candidate_key`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e qaiqrt.DynamicEntry
		if err := rows.Scan(&e.CandidateKey, &e.Title, &e.Period, &e.Cost, &e.Benefit, &e.Value, &e.WaveHint); err != nil {
			return nil, err
		}
		r.Entries = append(r.Entries, e)
	}
	return r, rows.Err()
}

func (d *DB) ListDynamicRuns(taskID int64) ([]qaiqrt.DynamicSummary, error) {
	rows, err := d.Query(`
SELECT id,graph_id,task_id,
 COALESCE((options->>'periods')::int,0),
 COALESCE(score->>'value','0')::float8,solver,created_at
FROM qrt_dynamic_runs WHERE $1<=0 OR task_id=$1 ORDER BY created_at DESC,id DESC LIMIT 200`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []qaiqrt.DynamicSummary
	for rows.Next() {
		var s qaiqrt.DynamicSummary
		var created time.Time
		if err := rows.Scan(&s.ID, &s.GraphID, &s.TaskID, &s.Periods, &s.Value, &s.Solver, &created); err != nil {
			return nil, err
		}
		s.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, s)
	}
	return out, rows.Err()
}

func sortedQRTNodeKeys(nodes map[string]*qaiqrt.Node) []string {
	out := make([]string, 0, len(nodes))
	for k := range nodes {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func defaultJSON(raw []byte) []byte {
	if len(raw) == 0 {
		return []byte("{}")
	}
	return raw
}

func nullInt(n sql.NullInt64) any {
	if !n.Valid {
		return nil
	}
	return n.Int64
}

func nullInt64(n int64) any {
	if n <= 0 {
		return nil
	}
	return n
}
