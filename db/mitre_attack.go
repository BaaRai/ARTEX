package db

import (
	"time"

	"github.com/Autumn-27/artex/mitreattack"
)

func (d *DB) SaveMITREMapping(m *mitreattack.Mapping) (int64, error) {
	if err := mitreattack.NormalizeMapping(m); err != nil {
		return 0, err
	}
	id := m.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE mitre_attack_mappings SET task_id=$1,entity_type=$2,entity_id=$3,technique_id=$4,
 technique_name=$5,domain=$6,source=$7,confidence=$8,evidence=$9,status=$10
WHERE id=$11 AND ($12<=0 OR task_id=$12)`,
			m.TaskID, m.EntityType, m.EntityID, m.TechniqueID, m.TechniqueName,
			string(m.Domain), m.Source, m.Confidence, m.Evidence, m.Status, id, m.TaskID)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := d.QueryRow(`
INSERT INTO mitre_attack_mappings(
 task_id,entity_type,entity_id,technique_id,technique_name,domain,source,confidence,evidence,status)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT(task_id,entity_type,entity_id,technique_id,source)
DO UPDATE SET technique_name=EXCLUDED.technique_name,domain=EXCLUDED.domain,
 confidence=EXCLUDED.confidence,evidence=EXCLUDED.evidence,status=EXCLUDED.status
RETURNING id`,
		m.TaskID, m.EntityType, m.EntityID, m.TechniqueID, m.TechniqueName,
		string(m.Domain), m.Source, m.Confidence, m.Evidence, m.Status).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *DB) DeleteMITREMapping(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM mitre_attack_mappings WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func (d *DB) ListMITREMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]mitreattack.Mapping, error) {
	rows, err := d.Query(`
SELECT id,task_id,entity_type,entity_id,technique_id,technique_name,domain,source,
 confidence,evidence,status,created_at
FROM mitre_attack_mappings
WHERE ($1<=0 OR task_id=$1)
 AND ($2='' OR entity_type=$2)
 AND ($3<=0 OR entity_id=$3)
 AND ($4='' OR technique_id=$4)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, entityType, entityID, techniqueID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []mitreattack.Mapping
	for rows.Next() {
		var m mitreattack.Mapping
		var domain string
		var created time.Time
		if err := rows.Scan(&m.ID, &m.TaskID, &m.EntityType, &m.EntityID, &m.TechniqueID,
			&m.TechniqueName, &domain, &m.Source, &m.Confidence, &m.Evidence, &m.Status, &created); err != nil {
			return nil, err
		}
		m.Domain = mitreattack.Domain(domain)
		m.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, m)
	}
	return out, rows.Err()
}
