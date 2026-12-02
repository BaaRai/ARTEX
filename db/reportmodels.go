package db

import (
	"encoding/json"

	"github.com/Autumn-27/artex/reportmodels"
)

func (d *DB) ListReportModels() ([]reportmodels.Model, error) {
	rows, err := d.Query(`
SELECT key,name,provider,source,source_url,report_type,industry,description,
 COALESCE(sections,'[]'::jsonb),COALESCE(sample_report,''),enabled
FROM report_models
WHERE enabled
ORDER BY provider,name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []reportmodels.Model{}
	for rows.Next() {
		var item reportmodels.Model
		var raw []byte
		if err := rows.Scan(&item.Key, &item.Name, &item.Provider, &item.Source, &item.SourceURL,
			&item.ReportType, &item.Industry, &item.Description, &raw, &item.SampleReport,
			&item.Enabled); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &item.Sections); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *DB) SaveReportDocument(doc *reportmodels.Document) error {
	if doc.Metadata == nil {
		doc.Metadata = map[string]string{}
	}
	scope, err := json.Marshal(doc.Scope)
	if err != nil {
		return err
	}
	findings, err := json.Marshal(doc.Findings)
	if err != nil {
		return err
	}
	metadata, err := json.Marshal(doc.Metadata)
	if err != nil {
		return err
	}
	return d.QueryRow(`
INSERT INTO report_documents(task_id,model_key,title,status,scope,findings,metadata,markdown)
VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb,$8)
RETURNING id,created_at::text`,
		doc.TaskID, doc.ModelKey, doc.Title, doc.Status, scope, findings, metadata,
		doc.Markdown).Scan(&doc.ID, &doc.CreatedAt)
}

func (d *DB) ListReportDocuments(taskID int64, limit int) ([]reportmodels.Document, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id,task_id,model_key,title,status,COALESCE(scope,'[]'::jsonb),
 COALESCE(findings,'[]'::jsonb),COALESCE(metadata,'{}'::jsonb),markdown,created_at::text
FROM report_documents
WHERE ($1<=0 OR task_id=$1)
ORDER BY created_at DESC,id DESC
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []reportmodels.Document{}
	for rows.Next() {
		doc, err := scanReportDocument(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *doc)
	}
	return out, rows.Err()
}

func (d *DB) GetReportDocument(id int64) (*reportmodels.Document, error) {
	row := d.QueryRow(`
SELECT id,task_id,model_key,title,status,COALESCE(scope,'[]'::jsonb),
 COALESCE(findings,'[]'::jsonb),COALESCE(metadata,'{}'::jsonb),markdown,created_at::text
FROM report_documents
WHERE id=$1`, id)
	return scanReportDocument(row)
}

func scanReportDocument(row interface{ Scan(...any) error }) (*reportmodels.Document, error) {
	var doc reportmodels.Document
	var scopeRaw, findingsRaw, metadataRaw []byte
	if err := row.Scan(&doc.ID, &doc.TaskID, &doc.ModelKey, &doc.Title, &doc.Status,
		&scopeRaw, &findingsRaw, &metadataRaw, &doc.Markdown, &doc.CreatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(scopeRaw, &doc.Scope); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(findingsRaw, &doc.Findings); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(metadataRaw, &doc.Metadata); err != nil {
		return nil, err
	}
	return &doc, nil
}
