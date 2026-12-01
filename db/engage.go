package db

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/engage"
)

func (d *DB) SaveEngageProfile(p *engage.Profile) (int64, error) {
	if err := engage.NormalizeProfile(p); err != nil {
		return 0, err
	}
	objects, err := json.Marshal(p.Objects)
	if err != nil {
		return 0, err
	}
	id := p.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE engage_profiles SET task_id=$1,asset_id=$2,name=$3,objects=$4::jsonb
WHERE id=$5 AND ($6<=0 OR task_id=$6)`,
			p.TaskID, p.AssetID, p.Name, string(objects), id, p.TaskID)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := d.QueryRow(`
INSERT INTO engage_profiles(task_id,asset_id,name,objects)
VALUES($1,$2,$3,$4::jsonb)
ON CONFLICT(task_id,asset_id,name) DO UPDATE SET objects=EXCLUDED.objects
RETURNING id`, p.TaskID, p.AssetID, p.Name, string(objects)).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *DB) DeleteEngageProfile(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM engage_profiles WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func scanEngageProfile(rows interface{ Scan(...any) error }) (*engage.Profile, error) {
	var p engage.Profile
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

func (d *DB) ListEngageProfiles(taskID int64, assetID int64) ([]engage.Profile, error) {
	rows, err := d.Query(`
SELECT id,task_id,asset_id,name,objects,created_at
FROM engage_profiles
WHERE ($1<=0 OR task_id=$1) AND ($2<=0 OR asset_id=$2)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]engage.Profile, 0)
	for rows.Next() {
		p, err := scanEngageProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (d *DB) GetEngageProfile(id, taskID int64) (*engage.Profile, error) {
	p, err := scanEngageProfile(d.QueryRow(`
SELECT id,task_id,asset_id,name,objects,created_at
FROM engage_profiles WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

func (d *DB) SaveEngageMapping(m *engage.Mapping) (int64, error) {
	if err := engage.NormalizeMapping(m); err != nil {
		return 0, err
	}
	goals, err := json.Marshal(m.GoalIDs)
	if err != nil {
		return 0, err
	}
	approaches, err := json.Marshal(m.ApproachIDs)
	if err != nil {
		return 0, err
	}
	id := m.ID
	if id > 0 {
		_, err := d.Exec(`
UPDATE engage_mappings SET task_id=$1,entity_type=$2,entity_id=$3,activity_id=$4,
 activity_name=$5,goal_ids=$6::jsonb,approach_ids=$7::jsonb,source=$8,confidence=$9,
 evidence=$10,status=$11
WHERE id=$12 AND ($13<=0 OR task_id=$13)`,
			m.TaskID, m.EntityType, m.EntityID, m.ActivityID, m.ActivityName,
			string(goals), string(approaches), m.Source, m.Confidence,
			m.Evidence, m.Status, id, m.TaskID)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := d.QueryRow(`
INSERT INTO engage_mappings(
 task_id,entity_type,entity_id,activity_id,activity_name,goal_ids,approach_ids,
 source,confidence,evidence,status)
VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9,$10,$11)
ON CONFLICT(task_id,entity_type,entity_id,activity_id,source)
DO UPDATE SET activity_name=EXCLUDED.activity_name,goal_ids=EXCLUDED.goal_ids,
 approach_ids=EXCLUDED.approach_ids,confidence=EXCLUDED.confidence,
 evidence=EXCLUDED.evidence,status=EXCLUDED.status
RETURNING id`,
		m.TaskID, m.EntityType, m.EntityID, m.ActivityID, m.ActivityName,
		string(goals), string(approaches), m.Source, m.Confidence,
		m.Evidence, m.Status).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (d *DB) DeleteEngageMapping(id, taskID int64) error {
	res, err := d.Exec(`DELETE FROM engage_mappings WHERE id=$1 AND ($2<=0 OR task_id=$2)`, id, taskID)
	if err != nil {
		return err
	}
	return oneRow(res, nil)
}

func (d *DB) ListEngageMappings(taskID int64, entityType string, entityID int64, activityID string) ([]engage.Mapping, error) {
	rows, err := d.Query(`
SELECT id,task_id,entity_type,entity_id,activity_id,activity_name,
 COALESCE(goal_ids,'[]'::jsonb),COALESCE(approach_ids,'[]'::jsonb),source,
 confidence,evidence,status,created_at
FROM engage_mappings
WHERE ($1<=0 OR task_id=$1)
 AND ($2='' OR entity_type=$2)
 AND ($3<=0 OR entity_id=$3)
 AND ($4='' OR activity_id=$4)
ORDER BY created_at DESC,id DESC LIMIT 500`, taskID, entityType, entityID, activityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]engage.Mapping, 0)
	for rows.Next() {
		var m engage.Mapping
		var goalsJSON, approachesJSON string
		var created time.Time
		if err := rows.Scan(&m.ID, &m.TaskID, &m.EntityType, &m.EntityID, &m.ActivityID,
			&m.ActivityName, &goalsJSON, &approachesJSON, &m.Source, &m.Confidence,
			&m.Evidence, &m.Status, &created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(goalsJSON), &m.GoalIDs); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(approachesJSON), &m.ApproachIDs); err != nil {
			return nil, err
		}
		m.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, m)
	}
	return out, rows.Err()
}
