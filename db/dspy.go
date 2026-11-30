package db

import (
	"time"

	"github.com/Autumn-27/artex/dspy"
)

type DspyStats struct {
	Signatures int64 `json:"signatures"`
	Modules    int64 `json:"modules"`
	Examples   int64 `json:"examples"`
	Reports    int64 `json:"reports"`
}

func (d *DB) UpsertDspySignatures(signatures []dspy.Signature, runID string) (int64, error) {
	if runID == "" {
		runID = "dspy-report"
	}
	var upserted int64
	for _, item := range signatures {
		if item.ID == "" {
			continue
		}
		inputs, err := jsonOrEmpty(item.Inputs)
		if err != nil {
			return upserted, err
		}
		outputs, err := jsonOrEmpty(item.Outputs)
		if err != nil {
			return upserted, err
		}
		_, err = d.Exec(`
INSERT INTO dspy_signatures(run_id,signature_id,name,inputs,outputs,instruction)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT(signature_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, name=EXCLUDED.name, inputs=EXCLUDED.inputs,
 outputs=EXCLUDED.outputs, instruction=EXCLUDED.instruction`,
			runID, item.ID, item.Name, string(inputs), string(outputs), item.Instruction)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListDspySignatures(limit int) ([]dspy.Signature, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id,signature_id,name,inputs,outputs,instruction
FROM dspy_signatures ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]dspy.Signature, 0)
	for rows.Next() {
		var item dspy.Signature
		var dbID int64
		var inputs, outputs string
		if err := rows.Scan(&dbID, &item.ID, &item.Name, &inputs, &outputs, &item.Instruction); err != nil {
			return nil, err
		}
		if err := scanJSON(inputs, &item.Inputs); err != nil {
			return nil, err
		}
		if err := scanJSON(outputs, &item.Outputs); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) UpsertDspyModules(modules []dspy.Module, runID string) (int64, error) {
	if runID == "" {
		runID = "dspy-report"
	}
	var upserted int64
	for _, item := range modules {
		if item.ID == "" {
			continue
		}
		demonstrations, err := jsonOrEmpty(item.Demonstrations)
		if err != nil {
			return upserted, err
		}
		_, err = d.Exec(`
INSERT INTO dspy_modules(run_id,module_id,signature_id,kind,prompt,score,demonstrations,source)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(module_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, signature_id=EXCLUDED.signature_id, kind=EXCLUDED.kind,
 prompt=EXCLUDED.prompt, score=EXCLUDED.score, demonstrations=EXCLUDED.demonstrations,
 source=EXCLUDED.source`,
			runID, item.ID, item.SignatureID, item.Kind, item.Prompt, item.Score,
			string(demonstrations), item.Source)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListDspyModules(limit int) ([]dspy.Module, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id,module_id,signature_id,kind,prompt,score,demonstrations,source
FROM dspy_modules ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]dspy.Module, 0)
	for rows.Next() {
		var item dspy.Module
		var dbID int64
		var demonstrations string
		if err := rows.Scan(&dbID, &item.ID, &item.SignatureID, &item.Kind, &item.Prompt,
			&item.Score, &demonstrations, &item.Source); err != nil {
			return nil, err
		}
		if err := scanJSON(demonstrations, &item.Demonstrations); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) UpsertDspyExamples(examples []dspy.Example, runID string) (int64, error) {
	if runID == "" {
		runID = "dspy-report"
	}
	var upserted int64
	for _, item := range examples {
		if item.ID == "" {
			continue
		}
		_, err := d.Exec(`
INSERT INTO dspy_examples(run_id,example_id,signature_id,input,output,score)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT(example_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, signature_id=EXCLUDED.signature_id, input=EXCLUDED.input,
 output=EXCLUDED.output, score=EXCLUDED.score`,
			runID, item.ID, item.SignatureID, item.Input, item.Output, item.Score)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListDspyExamples(limit int) ([]dspy.Example, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id,example_id,signature_id,input,output,score
FROM dspy_examples ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]dspy.Example, 0)
	for rows.Next() {
		var item dspy.Example
		var dbID int64
		if err := rows.Scan(&dbID, &item.ID, &item.SignatureID, &item.Input, &item.Output,
			&item.Score); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) InsertDspyReport(report *dspy.Report) (int64, error) {
	if report.RunID == "" {
		report.RunID = "dspy-report"
	}
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	selections, err := jsonOrEmpty(report.Selections)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = dspy.StatusShadow
	}
	if report.Verdict == "" {
		report.Verdict = dspy.VerdictInsufficient
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO dspy_reports(run_id,task,metric,config,status,verdict,compiled_prompt,selections,signals,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
		report.RunID, report.Task, report.Metric, string(config), report.Status,
		report.Verdict, report.CompiledPrompt, string(selections), string(signals),
		report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListDspyReports(limit int) ([]dspy.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id,run_id,task,metric,config,status,verdict,compiled_prompt,selections,signals,created_at
FROM dspy_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]dspy.Report, 0)
	for rows.Next() {
		var report dspy.Report
		var config, selections, signals string
		if err := rows.Scan(&report.ID, &report.RunID, &report.Task, &report.Metric, &config,
			&report.Status, &report.Verdict, &report.CompiledPrompt, &selections, &signals,
			&report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(selections, &report.Selections); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) DspyStats() (DspyStats, error) {
	var s DspyStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM dspy_signatures),
 (SELECT COUNT(*) FROM dspy_modules),
 (SELECT COUNT(*) FROM dspy_examples),
 (SELECT COUNT(*) FROM dspy_reports)`).Scan(&s.Signatures, &s.Modules, &s.Examples, &s.Reports)
	return s, err
}
