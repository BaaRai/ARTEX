package db

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/atlas"
)

func (d *DB) SaveAtlasProfile(p *atlas.Profile) (int64, error) {
	if err := atlas.NormalizeProfile(p); err != nil {
		return 0, err
	}
	objects, err := json.Marshal(p.Objects)
	if err != nil {
		return 0, err
	}
	id := p.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE atlas_profiles SET task_id=$1,asset_id=$2,name=$3,objects=$4::jsonb
WHERE id=$5 AND ($6<=0 OR task_id=$6)`,
			p.TaskID, p.AssetID, p.Name, string(objects), id, p.TaskID)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := d.QueryRow(`
INSERT INTO atlas_profiles(task_id,asset_id,name,objects)
VALUES($1,$2,$3,$4::jsonb)
ON CONFLICT(task_id,asset_id,name) DO UPDATE SET objects=EXCLUDED.objects
RETURNING id`, p.TaskID, p.AssetID, p.Name, string(objects)).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *DB) DeleteAtlasProfile(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM atlas_profiles WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func scanAtlasProfile(rows interface{ Scan(...any) error }) (*atlas.Profile, error) {
	var p atlas.Profile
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

func (d *DB) ListAtlasProfiles(taskID int64, assetID int64) ([]atlas.Profile, error) {
	rows, err := d.Query(`
SELECT id,task_id,asset_id,name,objects,created_at
FROM atlas_profiles
WHERE ($1<=0 OR task_id=$1) AND ($2<=0 OR asset_id=$2)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]atlas.Profile, 0)
	for rows.Next() {
		p, err := scanAtlasProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (d *DB) GetAtlasProfile(id, taskID int64) (*atlas.Profile, error) {
	p, err := scanAtlasProfile(d.QueryRow(`
SELECT id,task_id,asset_id,name,objects,created_at
FROM atlas_profiles WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

func (d *DB) SaveAtlasMapping(m *atlas.Mapping) (int64, error) {
	if err := atlas.NormalizeMapping(m); err != nil {
		return 0, err
	}
	tactics, err := json.Marshal(m.TacticIDs)
	if err != nil {
		return 0, err
	}
	id := m.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE atlas_mappings SET task_id=$1,entity_type=$2,entity_id=$3,technique_id=$4,
 technique_name=$5,tactic_ids=$6::jsonb,source=$7,confidence=$8,evidence=$9,status=$10
WHERE id=$11 AND ($12<=0 OR task_id=$12)`,
			m.TaskID, m.EntityType, m.EntityID, m.TechniqueID, m.TechniqueName,
			string(tactics), m.Source, m.Confidence, m.Evidence, m.Status, id, m.TaskID)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := d.QueryRow(`
INSERT INTO atlas_mappings(
 task_id,entity_type,entity_id,technique_id,technique_name,tactic_ids,source,confidence,evidence,status)
VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10)
ON CONFLICT(task_id,entity_type,entity_id,technique_id,source)
DO UPDATE SET technique_name=EXCLUDED.technique_name,tactic_ids=EXCLUDED.tactic_ids,
 confidence=EXCLUDED.confidence,evidence=EXCLUDED.evidence,status=EXCLUDED.status
RETURNING id`,
		m.TaskID, m.EntityType, m.EntityID, m.TechniqueID, m.TechniqueName,
		string(tactics), m.Source, m.Confidence, m.Evidence, m.Status).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *DB) DeleteAtlasMapping(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM atlas_mappings WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func (d *DB) ListAtlasMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]atlas.Mapping, error) {
	rows, err := d.Query(`
SELECT id,task_id,entity_type,entity_id,technique_id,technique_name,COALESCE(tactic_ids,'[]'::jsonb),source,
 confidence,evidence,status,created_at
FROM atlas_mappings
WHERE ($1<=0 OR task_id=$1)
 AND ($2='' OR entity_type=$2)
 AND ($3<=0 OR entity_id=$3)
 AND ($4='' OR technique_id=$4)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, entityType, entityID, techniqueID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]atlas.Mapping, 0)
	for rows.Next() {
		var m atlas.Mapping
		var tacticsJSON string
		var created time.Time
		if err := rows.Scan(&m.ID, &m.TaskID, &m.EntityType, &m.EntityID, &m.TechniqueID,
			&m.TechniqueName, &tacticsJSON, &m.Source, &m.Confidence, &m.Evidence, &m.Status, &created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(tacticsJSON), &m.TacticIDs); err != nil {
			return nil, err
		}
		m.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, m)
	}
	return out, rows.Err()
}
