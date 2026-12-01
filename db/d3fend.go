package db

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/d3fend"
)

func (d *DB) SaveD3FENDProfile(p *d3fend.Profile) (int64, error) {
	if err := d3fend.NormalizeProfile(p); err != nil {
		return 0, err
	}
	objects, err := json.Marshal(p.Objects)
	if err != nil {
		return 0, err
	}
	id := p.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE d3fend_profiles SET task_id=$1,asset_id=$2,name=$3,objects=$4::jsonb
WHERE id=$5 AND ($6<=0 OR task_id=$6)`,
			p.TaskID, p.AssetID, p.Name, string(objects), id, p.TaskID)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := d.QueryRow(`
INSERT INTO d3fend_profiles(task_id,asset_id,name,objects)
VALUES($1,$2,$3,$4::jsonb)
ON CONFLICT(task_id,asset_id,name) DO UPDATE SET objects=EXCLUDED.objects
RETURNING id`, p.TaskID, p.AssetID, p.Name, string(objects)).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *DB) DeleteD3FENDProfile(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM d3fend_profiles WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func scanD3FENDProfile(rows interface{ Scan(...any) error }) (*d3fend.Profile, error) {
	var p d3fend.Profile
	var objects string
	var created time.Time
	if err := rows.Scan(&p.ID, &p.TaskID, &p.AssetID, &p.Name, &objects, &created); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(objects), &p.Objects); err != nil {
		return nil, err
	}
	p.CreatedAt = created.UTC().Format(time.RFC3339)
	return &p, nil
}

func (d *DB) ListD3FENDProfiles(taskID int64, assetID int64) ([]d3fend.Profile, error) {
	rows, err := d.Query(`
SELECT id,task_id,asset_id,name,objects,created_at
FROM d3fend_profiles
WHERE ($1<=0 OR task_id=$1) AND ($2<=0 OR asset_id=$2)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]d3fend.Profile, 0)
	for rows.Next() {
		p, err := scanD3FENDProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (d *DB) GetD3FENDProfile(id, taskID int64) (*d3fend.Profile, error) {
	p, err := scanD3FENDProfile(d.QueryRow(`
SELECT id,task_id,asset_id,name,objects,created_at
FROM d3fend_profiles WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

func (d *DB) SaveD3FENDMapping(m *d3fend.Mapping) (int64, error) {
	if err := d3fend.NormalizeMapping(m); err != nil {
		return 0, err
	}
	id := m.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE d3fend_mappings SET task_id=$1,entity_type=$2,entity_id=$3,object_kind=$4,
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
INSERT INTO d3fend_mappings(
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

func (d *DB) DeleteD3FENDMapping(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM d3fend_mappings WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func (d *DB) ListD3FENDMappings(taskID int64, entityType string, entityID int64, objectID string) ([]d3fend.Mapping, error) {
	rows, err := d.Query(`
SELECT id,task_id,entity_type,entity_id,object_kind,object_id,object_name,source,
  confidence,evidence,status,created_at
FROM d3fend_mappings
WHERE ($1<=0 OR task_id=$1)
  AND ($2='' OR entity_type=$2)
  AND ($3<=0 OR entity_id=$3)
  AND ($4='' OR object_id=$4)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, entityType, entityID, objectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]d3fend.Mapping, 0)
	for rows.Next() {
		var m d3fend.Mapping
		var kind string
		var created time.Time
		if err := rows.Scan(&m.ID, &m.TaskID, &m.EntityType, &m.EntityID, &kind, &m.ObjectID,
			&m.ObjectName, &m.Source, &m.Confidence, &m.Evidence, &m.Status, &created); err != nil {
			return nil, err
		}
		m.ObjectKind = d3fend.Kind(kind)
		m.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, m)
	}
	return out, rows.Err()
}
