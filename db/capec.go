package db

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/capec"
)

var _ capec.Store = (*DB)(nil)

func (d *DB) SaveMapping(m *capec.Mapping) (int64, error) { return d.SaveCapecMapping(m) }
func (d *DB) DeleteMapping(id, taskID int64) error        { return d.DeleteCapecMapping(id, taskID) }
func (d *DB) ListMappings(taskID int64, entityType string, entityID int64, patternID string) ([]capec.Mapping, error) {
	return d.ListCapecMappings(taskID, entityType, entityID, patternID)
}

func (d *DB) SaveCapecMapping(m *capec.Mapping) (int64, error) {
	if err := capec.NormalizeMapping(m); err != nil {
		return 0, err
	}
	weaknesses, err := json.Marshal(m.Weaknesses)
	if err != nil {
		return 0, err
	}
	taxonomy, err := json.Marshal(m.Taxonomy)
	if err != nil {
		return 0, err
	}
	id := m.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE capec_mappings SET task_id=$1,entity_type=$2,entity_id=$3,pattern_id=$4,
 pattern_name=$5,weaknesses=$6::jsonb,taxonomy=$7::jsonb,source=$8,confidence=$9,
 evidence=$10,status=$11
WHERE id=$12 AND ($13<=0 OR task_id=$13)`,
			m.TaskID, m.EntityType, m.EntityID, m.PatternID, m.PatternName,
			string(weaknesses), string(taxonomy), m.Source, m.Confidence,
			m.Evidence, m.Status, id, m.TaskID)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := d.QueryRow(`
INSERT INTO capec_mappings(
 task_id,entity_type,entity_id,pattern_id,pattern_name,weaknesses,taxonomy,
 source,confidence,evidence,status)
VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9,$10,$11)
ON CONFLICT(task_id,entity_type,entity_id,pattern_id,source)
DO UPDATE SET pattern_name=EXCLUDED.pattern_name,weaknesses=EXCLUDED.weaknesses,
 taxonomy=EXCLUDED.taxonomy,confidence=EXCLUDED.confidence,evidence=EXCLUDED.evidence,
 status=EXCLUDED.status
RETURNING id`,
		m.TaskID, m.EntityType, m.EntityID, m.PatternID, m.PatternName,
		string(weaknesses), string(taxonomy), m.Source, m.Confidence,
		m.Evidence, m.Status).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *DB) DeleteCapecMapping(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM capec_mappings WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func scanCapecMapping(rows interface{ Scan(...any) error }) (*capec.Mapping, error) {
	var m capec.Mapping
	var weaknesses, taxonomy string
	var created time.Time
	if err := rows.Scan(&m.ID, &m.TaskID, &m.EntityType, &m.EntityID, &m.PatternID,
		&m.PatternName, &weaknesses, &taxonomy, &m.Source, &m.Confidence,
		&m.Evidence, &m.Status, &created); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(weaknesses), &m.Weaknesses); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(taxonomy), &m.Taxonomy); err != nil {
		return nil, err
	}
	m.CreatedAt = created.UTC().Format(time.RFC3339)
	return &m, nil
}

func (d *DB) ListCapecMappings(taskID int64, entityType string, entityID int64, patternID string) ([]capec.Mapping, error) {
	rows, err := d.Query(`
SELECT id,task_id,entity_type,entity_id,pattern_id,pattern_name,
 COALESCE(weaknesses,'[]'::jsonb),COALESCE(taxonomy,'[]'::jsonb),
 source,confidence,evidence,status,created_at
FROM capec_mappings
WHERE ($1<=0 OR task_id=$1)
 AND ($2='' OR entity_type=$2)
 AND ($3<=0 OR entity_id=$3)
 AND ($4='' OR pattern_id=$4)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, entityType, entityID, patternID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]capec.Mapping, 0)
	for rows.Next() {
		m, err := scanCapecMapping(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

func (d *DB) GetCapecMapping(id, taskID int64) (*capec.Mapping, error) {
	m, err := scanCapecMapping(d.QueryRow(`
SELECT id,task_id,entity_type,entity_id,pattern_id,pattern_name,
 COALESCE(weaknesses,'[]'::jsonb),COALESCE(taxonomy,'[]'::jsonb),
 source,confidence,evidence,status,created_at
FROM capec_mappings WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return m, err
}
