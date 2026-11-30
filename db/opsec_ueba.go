package db

import (
	"encoding/json"
	"time"

	ou "github.com/Autumn-27/artex/opsecueba"
)

type OpsecUebaStats struct {
	Signals       int64 `json:"signals"`
	Assessments   int64 `json:"assessments"`
	Canaries      int64 `json:"canaries"`
	CanaryHits    int64 `json:"canary_hits"`
	Events        int64 `json:"events"`
	Baselines     int64 `json:"baselines"`
	Anomalies     int64 `json:"anomalies"`
	Incidents     int64 `json:"incidents"`
	OpenIncidents int64 `json:"open_incidents"`
}

func jsonOrEmpty(v any) ([]byte, error) {
	if v == nil {
		return []byte("[]"), nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return []byte("[]"), nil
	}
	return b, nil
}

func scanJSON(b string, v any) error {
	if b == "" {
		return nil
	}
	return json.Unmarshal([]byte(b), v)
}

func (d *DB) InsertOpsecSignal(s *ou.Signal) (int64, error) {
	evidence, err := jsonOrEmpty(s.Evidence)
	if err != nil {
		return 0, err
	}
	if s.At.IsZero() {
		s.At = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO opsec_signals(source, kind, severity, actor, entity, target, indicator, evidence, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		s.Source, s.Kind, s.Severity, s.Actor, s.Entity, s.Target, s.Indicator, string(evidence), s.At).Scan(&id)
	return id, err
}

func (d *DB) ListOpsecSignals(limit int) ([]ou.Signal, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, source, kind, severity, actor, entity, target, indicator, evidence, created_at
FROM opsec_signals ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ou.Signal, 0)
	for rows.Next() {
		var s ou.Signal
		var evidence string
		if err := rows.Scan(&s.ID, &s.Source, &s.Kind, &s.Severity, &s.Actor, &s.Entity, &s.Target,
			&s.Indicator, &evidence, &s.At); err != nil {
			return nil, err
		}
		if err := scanJSON(evidence, &s.Evidence); err != nil {
			return nil, err
		}
		items = append(items, s)
	}
	return items, rows.Err()
}

func (d *DB) InsertOpsecAssessment(a *ou.Assessment) (int64, error) {
	dimensions, err := jsonOrEmpty(a.Dimensions)
	if err != nil {
		return 0, err
	}
	fingerprint, err := jsonOrEmpty(a.Fingerprint)
	if err != nil {
		return 0, err
	}
	recommendations, err := jsonOrEmpty(a.Recommendations)
	if err != nil {
		return 0, err
	}
	if a.EvaluatedAt.IsZero() {
		a.EvaluatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO opsec_assessments(score, level, dimensions, fingerprint, recommendations, created_at)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		a.Score, a.Level, string(dimensions), string(fingerprint), string(recommendations), a.EvaluatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListOpsecAssessments(limit int) ([]ou.Assessment, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, score, level, dimensions, fingerprint, recommendations, created_at
FROM opsec_assessments ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ou.Assessment, 0)
	for rows.Next() {
		var a ou.Assessment
		var dimensions, fingerprint, recommendations string
		if err := rows.Scan(&a.Score, &a.Level, &dimensions, &fingerprint, &recommendations, &a.EvaluatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(dimensions, &a.Dimensions); err != nil {
			return nil, err
		}
		if err := scanJSON(fingerprint, &a.Fingerprint); err != nil {
			return nil, err
		}
		if err := scanJSON(recommendations, &a.Recommendations); err != nil {
			return nil, err
		}
		items = append(items, a)
	}
	return items, rows.Err()
}

func (d *DB) InsertOpsecCanary(c *ou.CanaryToken) (int64, error) {
	if c.Status == "" {
		c.Status = "active"
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO opsec_canaries(tag, token, secret_ref, status, created_at)
VALUES ($1,$2,NULLIF($3,''),$4,$5) RETURNING id`,
		c.Tag, c.Value, c.SecretRef, c.Status, c.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListOpsecCanaries(limit int) ([]ou.CanaryToken, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, tag, token, COALESCE(secret_ref,''), status, created_at
FROM opsec_canaries ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ou.CanaryToken, 0)
	for rows.Next() {
		var c ou.CanaryToken
		if err := rows.Scan(&c.ID, &c.Tag, &c.Value, &c.SecretRef, &c.Status, &c.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, rows.Err()
}

func (d *DB) ActiveOpsecCanaries() ([]ou.CanaryToken, error) {
	rows, err := d.Query(`
SELECT id, tag, token, COALESCE(secret_ref,''), status, created_at
FROM opsec_canaries WHERE status='active' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ou.CanaryToken, 0)
	for rows.Next() {
		var c ou.CanaryToken
		if err := rows.Scan(&c.ID, &c.Tag, &c.Value, &c.SecretRef, &c.Status, &c.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, rows.Err()
}

func (d *DB) SetOpsecCanaryStatus(id int64, status string) error {
	column := "revoked_at"
	if status == "active" {
		column = "revoked_at = NULL"
	}
	query := `UPDATE opsec_canaries SET status=$2`
	if column == "revoked_at = NULL" {
		query += `, revoked_at = NULL`
	} else {
		query += `, revoked_at = now()`
	}
	query += ` WHERE id=$1`
	_, err := d.Exec(query, id, status)
	return err
}

func (d *DB) InsertCanaryHit(h *ou.CanaryHit) (int64, error) {
	if h.At.IsZero() {
		h.At = time.Now().UTC()
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO opsec_canary_hits(canary_id, tag, token, source, location, excerpt, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		h.CanaryID, h.Tag, h.Value, h.Source, h.Location, h.Excerpt, h.At).Scan(&id)
	return id, err
}

func (d *DB) ListCanaryHits(limit int) ([]ou.CanaryHit, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, canary_id, tag, token, source, location, excerpt, created_at
FROM opsec_canary_hits ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ou.CanaryHit, 0)
	for rows.Next() {
		var h ou.CanaryHit
		if err := rows.Scan(&h.ID, &h.CanaryID, &h.Tag, &h.Value, &h.Source, &h.Location, &h.Excerpt, &h.At); err != nil {
			return nil, err
		}
		items = append(items, h)
	}
	return items, rows.Err()
}

func (d *DB) InsertUEBAEvent(e *ou.BehaviorEvent) (int64, error) {
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO ueba_events(actor, entity, action, tool, target, host, command_digest, bytes_out,
 duration_ms, status, in_scope, created_at)
VALUES (NULLIF($1,''),NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),
 NULLIF($7,''),$8,$9,NULLIF($10,''),$11,$12) RETURNING id`,
		e.Actor, e.Entity, e.Action, e.Tool, e.Target, e.Host, e.CommandDigest, e.BytesOut,
		e.DurationMS, e.Status, e.InScope, e.At).Scan(&id)
	return id, err
}

func (d *DB) ListUEBAEvents(actor, entity string, limit int) ([]ou.BehaviorEvent, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id, COALESCE(actor,''), COALESCE(entity,''), COALESCE(action,''), COALESCE(tool,''),
 COALESCE(target,''), COALESCE(host,''), COALESCE(command_digest,''), bytes_out, duration_ms,
 COALESCE(status,''), in_scope, created_at
FROM ueba_events
WHERE (NULLIF($1,'') IS NULL OR actor=$1) AND (NULLIF($2,'') IS NULL OR entity=$2)
ORDER BY created_at, id LIMIT $3`, actor, entity, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ou.BehaviorEvent, 0)
	for rows.Next() {
		var e ou.BehaviorEvent
		if err := rows.Scan(&e.ID, &e.Actor, &e.Entity, &e.Action, &e.Tool, &e.Target, &e.Host,
			&e.CommandDigest, &e.BytesOut, &e.DurationMS, &e.Status, &e.InScope, &e.At); err != nil {
			return nil, err
		}
		items = append(items, e)
	}
	return items, rows.Err()
}

func (d *DB) UpsertUEBABaseline(b *ou.Baseline) (int64, error) {
	snapshot, err := jsonOrEmpty(b)
	if err != nil {
		return 0, err
	}
	if b.UpdatedAt.IsZero() {
		b.UpdatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO ueba_baselines(actor, entity, event_count, snapshot, updated_at)
VALUES (NULLIF($1,''),NULLIF($2,''),$3,$4,$5)
ON CONFLICT(actor, entity) DO UPDATE SET
 event_count=EXCLUDED.event_count, snapshot=EXCLUDED.snapshot, updated_at=EXCLUDED.updated_at
RETURNING id`, b.Actor, b.Entity, b.EventCount, string(snapshot), b.UpdatedAt).Scan(&id)
	return id, err
}

func (d *DB) GetUEBABaseline(actor, entity string) (ou.Baseline, error) {
	var b ou.Baseline
	var snapshot string
	err := d.QueryRow(`
SELECT id, COALESCE(actor,''), COALESCE(entity,''), event_count, snapshot, created_at, updated_at
FROM ueba_baselines WHERE actor=NULLIF($1,'') AND entity=NULLIF($2,'')`, actor, entity).
		Scan(&b.ID, &b.Actor, &b.Entity, &b.EventCount, &snapshot, &b.UpdatedAt, &b.UpdatedAt)
	if err != nil {
		return b, err
	}
	if err := scanJSON(snapshot, &b); err != nil {
		return b, err
	}
	b.Actor = actor
	b.Entity = entity
	return b, nil
}

func (d *DB) ListUEBABaselines(limit int) ([]ou.Baseline, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT snapshot FROM ueba_baselines ORDER BY updated_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ou.Baseline, 0)
	for rows.Next() {
		var snapshot string
		if err := rows.Scan(&snapshot); err != nil {
			return nil, err
		}
		var b ou.Baseline
		if err := scanJSON(snapshot, &b); err != nil {
			return nil, err
		}
		if b.Tools == nil {
			b.Tools = map[string]int{}
		}
		if b.Hosts == nil {
			b.Hosts = map[string]int{}
		}
		if b.Actions == nil {
			b.Actions = map[string]int{}
		}
		if b.ActiveHours == nil {
			b.ActiveHours = map[int]int{}
		}
		items = append(items, b)
	}
	return items, rows.Err()
}

func (d *DB) InsertUEBAAnomaly(a *ou.Anomaly) (int64, error) {
	evidence, err := jsonOrEmpty(a.Evidence)
	if err != nil {
		return 0, err
	}
	if a.At.IsZero() {
		a.At = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO ueba_anomalies(actor, entity, kind, severity, title, detail, confidence, evidence, created_at)
VALUES (NULLIF($1,''),NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		a.Actor, a.Entity, a.Kind, a.Severity, a.Title, a.Detail, a.Confidence, string(evidence), a.At).Scan(&id)
	return id, err
}

func (d *DB) ListUEBAAnomalies(actor, entity string, limit int) ([]ou.Anomaly, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, COALESCE(actor,''), COALESCE(entity,''), kind, severity, title, detail, confidence,
 evidence, created_at
FROM ueba_anomalies
WHERE (NULLIF($1,'') IS NULL OR actor=$1) AND (NULLIF($2,'') IS NULL OR entity=$2)
ORDER BY id DESC LIMIT $3`, actor, entity, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ou.Anomaly, 0)
	for rows.Next() {
		var a ou.Anomaly
		var evidence string
		if err := rows.Scan(&a.ID, &a.Actor, &a.Entity, &a.Kind, &a.Severity, &a.Title, &a.Detail,
			&a.Confidence, &evidence, &a.At); err != nil {
			return nil, err
		}
		if err := scanJSON(evidence, &a.Evidence); err != nil {
			return nil, err
		}
		items = append(items, a)
	}
	return items, rows.Err()
}

func (d *DB) UpsertUEBAIncident(i *ou.Incident) (int64, error) {
	anomalies, err := jsonOrEmpty(i.Anomalies)
	if err != nil {
		return 0, err
	}
	recommendations, err := jsonOrEmpty(i.Recommendations)
	if err != nil {
		return 0, err
	}
	if i.Status == "" {
		i.Status = "open"
	}
	if i.CreatedAt.IsZero() {
		i.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO ueba_incidents(actor, entity, title, severity, confidence, anomalies, recommendations, status, created_at)
VALUES (NULLIF($1,''),NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		i.Actor, i.Entity, i.Title, i.Severity, i.Confidence, string(anomalies), string(recommendations),
		i.Status, i.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListUEBAIncidents(limit int) ([]ou.Incident, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, COALESCE(actor,''), COALESCE(entity,''), title, severity, confidence, anomalies,
 recommendations, status, created_at FROM ueba_incidents ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ou.Incident, 0)
	for rows.Next() {
		var i ou.Incident
		var anomalies, recommendations string
		if err := rows.Scan(&i.ID, &i.Actor, &i.Entity, &i.Title, &i.Severity, &i.Confidence,
			&anomalies, &recommendations, &i.Status, &i.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(anomalies, &i.Anomalies); err != nil {
			return nil, err
		}
		if err := scanJSON(recommendations, &i.Recommendations); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

func (d *DB) SetUEBAIncidentStatus(id int64, status string) error {
	_, err := d.Exec(`UPDATE ueba_incidents SET status=$2, resolved_at=now() WHERE id=$1`, id, status)
	return err
}

func (d *DB) OpsecUebaStats() (OpsecUebaStats, error) {
	var s OpsecUebaStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM opsec_signals),
 (SELECT COUNT(*) FROM opsec_assessments),
 (SELECT COUNT(*) FROM opsec_canaries),
 (SELECT COUNT(*) FROM opsec_canary_hits),
 (SELECT COUNT(*) FROM ueba_events),
 (SELECT COUNT(*) FROM ueba_baselines),
 (SELECT COUNT(*) FROM ueba_anomalies),
 (SELECT COUNT(*) FROM ueba_incidents),
 (SELECT COUNT(*) FROM ueba_incidents WHERE status='open')`).Scan(
		&s.Signals, &s.Assessments, &s.Canaries, &s.CanaryHits, &s.Events, &s.Baselines,
		&s.Anomalies, &s.Incidents, &s.OpenIncidents)
	return s, err
}
