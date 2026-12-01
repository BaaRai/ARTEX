package db

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/emb3d"
)

func (d *DB) SaveEMB3DProfile(p *emb3d.Profile) (int64, error) {
	if err := emb3d.NormalizeProfile(p); err != nil {
		return 0, err
	}
	props, err := json.Marshal(p.Properties)
	if err != nil {
		return 0, err
	}
	id := p.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE emb3d_profiles SET task_id=$1,asset_id=$2,name=$3,properties=$4::jsonb
WHERE id=$5 AND ($6<=0 OR task_id=$6)`,
			p.TaskID, p.AssetID, p.Name, string(props), id, p.TaskID)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := d.QueryRow(`
INSERT INTO emb3d_profiles(task_id,asset_id,name,properties)
VALUES($1,$2,$3,$4::jsonb)
ON CONFLICT(task_id,asset_id,name) DO UPDATE SET properties=EXCLUDED.properties
RETURNING id`, p.TaskID, p.AssetID, p.Name, string(props)).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *DB) DeleteEMB3DProfile(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM emb3d_profiles WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func scanEMB3DProfile(rows interface{ Scan(...any) error }) (*emb3d.Profile, error) {
	var p emb3d.Profile
	var props string
	var created time.Time
	if err := rows.Scan(&p.ID, &p.TaskID, &p.AssetID, &p.Name, &props, &created); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(props), &p.Properties); err != nil {
		return nil, err
	}
	p.CreatedAt = created.UTC().Format(time.RFC3339)
	return &p, nil
}

func (d *DB) ListEMB3DProfiles(taskID int64, assetID int64) ([]emb3d.Profile, error) {
	rows, err := d.Query(`
SELECT id,task_id,asset_id,name,properties,created_at
FROM emb3d_profiles
WHERE ($1<=0 OR task_id=$1) AND ($2<=0 OR asset_id=$2)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]emb3d.Profile, 0)
	for rows.Next() {
		p, err := scanEMB3DProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (d *DB) GetEMB3DProfile(id, taskID int64) (*emb3d.Profile, error) {
	p, err := scanEMB3DProfile(d.QueryRow(`
SELECT id,task_id,asset_id,name,properties,created_at
FROM emb3d_profiles WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

func (d *DB) SaveEMB3DMapping(m *emb3d.Mapping) (int64, error) {
	if err := emb3d.NormalizeMapping(m); err != nil {
		return 0, err
	}
	id := m.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE emb3d_mappings SET task_id=$1,entity_type=$2,entity_id=$3,object_kind=$4,
 object_id=$5,object_name=$6,source=$7,confidence=$8,evidence=$9,status=$10
WHERE id=$11 AND ($12<=0 OR task_id=$12)`,
			m.TaskID, m.EntityType, m.EntityID, string(m.ObjectKind), m.ObjectID, m.ObjectName,
			m.Source, m.Confidence, m.Evidence, m.Status, id, m.TaskID)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := d.QueryRow(`
INSERT INTO emb3d_mappings(
 task_id,entity_type,entity_id,object_kind,object_id,object_name,source,confidence,evidence,status)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT(task_id,entity_type,entity_id,object_id,source)
DO UPDATE SET object_kind=EXCLUDED.object_kind,object_name=EXCLUDED.object_name,
 confidence=EXCLUDED.confidence,evidence=EXCLUDED.evidence,status=EXCLUDED.status
RETURNING id`,
		m.TaskID, m.EntityType, m.EntityID, string(m.ObjectKind), m.ObjectID, m.ObjectName,
		m.Source, m.Confidence, m.Evidence, m.Status).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *DB) DeleteEMB3DMapping(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM emb3d_mappings WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func (d *DB) ListEMB3DMappings(taskID int64, entityType string, entityID int64, objectID string) ([]emb3d.Mapping, error) {
	rows, err := d.Query(`
SELECT id,task_id,entity_type,entity_id,object_kind,object_id,object_name,source,
 confidence,evidence,status,created_at
FROM emb3d_mappings
WHERE ($1<=0 OR task_id=$1)
 AND ($2='' OR entity_type=$2)
 AND ($3<=0 OR entity_id=$3)
 AND ($4='' OR object_id=$4)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, entityType, entityID, objectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]emb3d.Mapping, 0)
	for rows.Next() {
		var m emb3d.Mapping
		var kind string
		var created time.Time
		if err := rows.Scan(&m.ID, &m.TaskID, &m.EntityType, &m.EntityID, &kind, &m.ObjectID,
			&m.ObjectName, &m.Source, &m.Confidence, &m.Evidence, &m.Status, &created); err != nil {
			return nil, err
		}
		m.ObjectKind = emb3d.Kind(kind)
		m.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, m)
	}
	return out, rows.Err()
}
