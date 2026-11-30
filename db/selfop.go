package db

import (
	"time"

	"github.com/Autumn-27/artex/selfop"
)

type SelfOpStats struct {
	Versions  int64 `json:"versions"`
	Instances int64 `json:"instances"`
	Gradients int64 `json:"gradients"`
	Reports   int64 `json:"reports"`
	Commits   int64 `json:"commits"`
	Converged int64 `json:"converged"`
}

func (d *DB) UpsertSelfOpVersions(versions []selfop.ContextVersion) (int64, error) {
	var upserted int64
	for _, version := range versions {
		if version.VersionID == "" {
			continue
		}
		if version.CreatedAt.IsZero() {
			version.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO selfop_versions(version_id, artifact, name, content_hash, note, created_at)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT(version_id) DO UPDATE SET
 artifact=EXCLUDED.artifact, name=EXCLUDED.name, content_hash=EXCLUDED.content_hash,
 note=EXCLUDED.note`,
			version.VersionID, version.Artifact, version.Name, version.ContentHash,
			version.Note, version.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListSelfOpVersions(limit int) ([]selfop.ContextVersion, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, version_id, artifact, name, content_hash, note, created_at
FROM selfop_versions ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]selfop.ContextVersion, 0)
	for rows.Next() {
		var version selfop.ContextVersion
		if err := rows.Scan(&version.ID, &version.VersionID, &version.Artifact, &version.Name,
			&version.ContentHash, &version.Note, &version.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, version)
	}
	return items, rows.Err()
}

func (d *DB) UpsertSelfOpInstances(instances []selfop.Instance) (int64, error) {
	var upserted int64
	for _, instance := range instances {
		if instance.InstanceID == "" {
			continue
		}
		if instance.CreatedAt.IsZero() {
			instance.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO selfop_instances(instance_id, task_id, version_id, artifact, success, score,
 failure_kind, trajectory, evaluator, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT(instance_id) DO UPDATE SET
 task_id=EXCLUDED.task_id, version_id=EXCLUDED.version_id, artifact=EXCLUDED.artifact,
 success=EXCLUDED.success, score=EXCLUDED.score, failure_kind=EXCLUDED.failure_kind,
 trajectory=EXCLUDED.trajectory, evaluator=EXCLUDED.evaluator`,
			instance.InstanceID, instance.TaskID, instance.VersionID, instance.Artifact,
			instance.Success, instance.Score, instance.FailureKind, instance.Trajectory,
			instance.Evaluator, instance.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListSelfOpInstances(limit int) ([]selfop.Instance, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id, instance_id, task_id, version_id, artifact, success, score, failure_kind,
 trajectory, evaluator, created_at
FROM selfop_instances ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]selfop.Instance, 0)
	for rows.Next() {
		var instance selfop.Instance
		if err := rows.Scan(&instance.ID, &instance.InstanceID, &instance.TaskID, &instance.VersionID,
			&instance.Artifact, &instance.Success, &instance.Score, &instance.FailureKind,
			&instance.Trajectory, &instance.Evaluator, &instance.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, instance)
	}
	return items, rows.Err()
}

func (d *DB) InsertSelfOpGradients(gradients []selfop.Gradient) (int64, error) {
	var inserted int64
	for _, gradient := range gradients {
		if gradient.CreatedAt.IsZero() {
			gradient.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO selfop_gradients(gradient_id, instance_id, version_id, artifact, target, direction,
 strength, cluster_key, evidence, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT(gradient_id) DO UPDATE SET
 instance_id=EXCLUDED.instance_id, version_id=EXCLUDED.version_id, artifact=EXCLUDED.artifact,
 target=EXCLUDED.target, direction=EXCLUDED.direction, strength=EXCLUDED.strength,
 cluster_key=EXCLUDED.cluster_key, evidence=EXCLUDED.evidence`,
			gradient.GradientID, gradient.InstanceID, gradient.VersionID, gradient.Artifact,
			gradient.Target, gradient.Direction, gradient.Strength, gradient.ClusterKey,
			gradient.Evidence, gradient.CreatedAt)
		if err != nil {
			return inserted, err
		}
		inserted++
	}
	return inserted, nil
}

func (d *DB) ListSelfOpGradients(limit int) ([]selfop.Gradient, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id, gradient_id, instance_id, version_id, artifact, target, direction, strength,
 cluster_key, evidence, created_at
FROM selfop_gradients ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]selfop.Gradient, 0)
	for rows.Next() {
		var gradient selfop.Gradient
		if err := rows.Scan(&gradient.ID, &gradient.GradientID, &gradient.InstanceID, &gradient.VersionID,
			&gradient.Artifact, &gradient.Target, &gradient.Direction, &gradient.Strength,
			&gradient.ClusterKey, &gradient.Evidence, &gradient.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, gradient)
	}
	return items, rows.Err()
}

func (d *DB) InsertSelfOpReport(report *selfop.Report) (int64, error) {
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	candidates, err := jsonOrEmpty(report.Candidates)
	if err != nil {
		return 0, err
	}
	ledger, err := jsonOrEmpty(report.GradientsLedger)
	if err != nil {
		return 0, err
	}
	massSeries, err := jsonOrEmpty(report.MassSeries)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = "shadow"
	}
	if report.Verdict == "" {
		report.Verdict = "clean"
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO selfop_reports(config, status, verdict, instances, versions, gradients, candidates,
 gradients_ledger, mass_series, converged, stop_at, signals, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
		string(config), report.Status, report.Verdict, report.Instances, report.Versions,
		report.Gradients, string(candidates), string(ledger), string(massSeries),
		report.Converged, report.StopAt, string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListSelfOpReports(limit int) ([]selfop.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, config, status, verdict, instances, versions, gradients, candidates,
 gradients_ledger, mass_series, converged, stop_at, signals, created_at
FROM selfop_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]selfop.Report, 0)
	for rows.Next() {
		var report selfop.Report
		var config, candidates, ledger, massSeries, signals string
		if err := rows.Scan(&report.ID, &config, &report.Status, &report.Verdict,
			&report.Instances, &report.Versions, &report.Gradients, &candidates,
			&ledger, &massSeries, &report.Converged, &report.StopAt, &signals,
			&report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(candidates, &report.Candidates); err != nil {
			return nil, err
		}
		if err := scanJSON(ledger, &report.GradientsLedger); err != nil {
			return nil, err
		}
		if err := scanJSON(massSeries, &report.MassSeries); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) SelfOpStats() (SelfOpStats, error) {
	var s SelfOpStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM selfop_versions),
 (SELECT COUNT(*) FROM selfop_instances),
 (SELECT COUNT(*) FROM selfop_gradients),
 (SELECT COUNT(*) FROM selfop_reports),
 (SELECT COUNT(*) FROM selfop_reports WHERE verdict='commit'),
 (SELECT COUNT(*) FROM selfop_reports WHERE verdict='converged')`).Scan(&s.Versions,
		&s.Instances, &s.Gradients, &s.Reports, &s.Commits, &s.Converged)
	return s, err
}
