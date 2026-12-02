package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type MitreDashboardBucket struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

type MitreDashboardFramework struct {
	Key             string                 `json:"key"`
	Label           string                 `json:"label"`
	Mappings        int64                  `json:"mappings"`
	Profiles        int64                  `json:"profiles"`
	DistinctObjects int64                  `json:"distinct_objects"`
	HighConfidence  int64                  `json:"high_confidence"`
	Confirmed       int64                  `json:"confirmed"`
	LastMappedAt    *string                `json:"last_mapped_at"`
	Statuses        []MitreDashboardBucket `json:"statuses"`
	Sources         []MitreDashboardBucket `json:"sources"`
	Segments        []MitreDashboardBucket `json:"segments"`
	Daily           []MitreDashboardBucket `json:"daily"`
}

type MitreDashboardActivity struct {
	Framework string `json:"framework"`
	ObjectID  string `json:"object_id"`
	Object    string `json:"object"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	TaskID    int64  `json:"task_id"`
	CreatedAt string `json:"created_at"`
}

type MitreDashboardStats struct {
	GeneratedAt      time.Time                 `json:"generated_at"`
	TotalMappings    int64                     `json:"total_mappings"`
	TotalProfiles    int64                     `json:"total_profiles"`
	ActiveFrameworks int64                     `json:"active_frameworks"`
	Frameworks       []MitreDashboardFramework `json:"frameworks"`
	RecentActivity   []MitreDashboardActivity  `json:"recent_activity"`
}

type mitreDashboardConfig struct {
	Key              string
	Label            string
	MappingTable     string
	ObjectIDColumn   string
	ObjectNameColumn string
	ProfileTable     string
	SegmentColumn    string
	DomainFilter     string
	IncludeInTotals  bool
}

var mitreDashboardConfigs = []mitreDashboardConfig{
	{
		Key: "attack", Label: "MITRE ATT&CK", MappingTable: "mitre_attack_mappings",
		ObjectIDColumn: "technique_id", ObjectNameColumn: "technique_name",
		SegmentColumn: "domain", IncludeInTotals: true,
	},
	{
		Key: "attack-ics", Label: "MITRE ATT&CK ICS", MappingTable: "mitre_attack_mappings",
		ObjectIDColumn: "technique_id", ObjectNameColumn: "technique_name",
		SegmentColumn: "domain", DomainFilter: " AND domain='ics'",
	},
	{
		Key: "emb3d", Label: "MITRE EMB3D", MappingTable: "emb3d_mappings",
		ObjectIDColumn: "object_id", ObjectNameColumn: "object_name",
		ProfileTable: "emb3d_profiles", SegmentColumn: "object_kind", IncludeInTotals: true,
	},
	{
		Key: "d3fend", Label: "MITRE D3FEND", MappingTable: "d3fend_mappings",
		ObjectIDColumn: "object_id", ObjectNameColumn: "object_name",
		ProfileTable: "d3fend_profiles", SegmentColumn: "object_kind", IncludeInTotals: true,
	},
	{
		Key: "atlas", Label: "MITRE ATLAS", MappingTable: "atlas_mappings",
		ObjectIDColumn: "technique_id", ObjectNameColumn: "technique_name",
		ProfileTable: "atlas_profiles", SegmentColumn: "entity_type", IncludeInTotals: true,
	},
	{
		Key: "fight", Label: "MITRE FiGHT", MappingTable: "fight_mappings",
		ObjectIDColumn: "technique_id", ObjectNameColumn: "technique_name",
		ProfileTable: "fight_profiles", SegmentColumn: "entity_type", IncludeInTotals: true,
	},
	{
		Key: "engage", Label: "MITRE Engage", MappingTable: "engage_mappings",
		ObjectIDColumn: "activity_id", ObjectNameColumn: "activity_name",
		ProfileTable: "engage_profiles", SegmentColumn: "entity_type", IncludeInTotals: true,
	},
	{
		Key: "capec", Label: "MITRE CAPEC", MappingTable: "capec_mappings",
		ObjectIDColumn: "pattern_id", ObjectNameColumn: "pattern_name",
		SegmentColumn: "entity_type", IncludeInTotals: true,
	},
}

func (d *DB) MitreDashboardStats(taskID int64) (MitreDashboardStats, error) {
	out := MitreDashboardStats{
		GeneratedAt:    time.Now().UTC(),
		Frameworks:     []MitreDashboardFramework{},
		RecentActivity: []MitreDashboardActivity{},
	}
	for _, cfg := range mitreDashboardConfigs {
		fw := MitreDashboardFramework{
			Key:      cfg.Key,
			Label:    cfg.Label,
			Statuses: []MitreDashboardBucket{},
			Sources:  []MitreDashboardBucket{},
			Segments: []MitreDashboardBucket{},
			Daily:    []MitreDashboardBucket{},
		}
		query := fmt.Sprintf(`
SELECT COUNT(*), COUNT(DISTINCT %s),
 COALESCE(SUM(CASE WHEN confidence >= 0.7 THEN 1 ELSE 0 END), 0),
 COALESCE(SUM(CASE WHEN lower(status) IN ('confirmed','validated','accepted','remediated') THEN 1 ELSE 0 END), 0),
 MAX(created_at)
FROM %s
WHERE ($1<=0 OR task_id=$1)%s`,
			cfg.ObjectIDColumn, cfg.MappingTable, cfg.DomainFilter)
		var last sql.NullTime
		if err := d.QueryRow(query, taskID).Scan(&fw.Mappings, &fw.DistinctObjects, &fw.HighConfidence, &fw.Confirmed, &last); err != nil {
			return out, err
		}
		if last.Valid {
			formatted := last.Time.UTC().Format(time.RFC3339)
			fw.LastMappedAt = &formatted
		}
		if cfg.ProfileTable != "" {
			if err := d.QueryRow(
				fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE ($1<=0 OR task_id=$1)`, cfg.ProfileTable),
				taskID,
			).Scan(&fw.Profiles); err != nil {
				return out, err
			}
		}
		var err error
		if fw.Statuses, err = d.mitreDashboardBuckets(taskID, cfg, "status", false); err != nil {
			return out, err
		}
		if fw.Sources, err = d.mitreDashboardBuckets(taskID, cfg, "source", false); err != nil {
			return out, err
		}
		if fw.Segments, err = d.mitreDashboardBuckets(taskID, cfg, cfg.SegmentColumn, false); err != nil {
			return out, err
		}
		if fw.Daily, err = d.mitreDashboardBuckets(taskID, cfg, "created_at", true); err != nil {
			return out, err
		}
		out.Frameworks = append(out.Frameworks, fw)
		if cfg.IncludeInTotals {
			out.TotalMappings += fw.Mappings
			out.TotalProfiles += fw.Profiles
			if fw.Mappings > 0 || fw.Profiles > 0 {
				out.ActiveFrameworks++
			}
		}
	}
	recent, err := d.mitreDashboardRecentActivity(taskID)
	if err != nil {
		return out, err
	}
	out.RecentActivity = recent
	return out, nil
}

func (d *DB) mitreDashboardBuckets(taskID int64, cfg mitreDashboardConfig, column string, daily bool) ([]MitreDashboardBucket, error) {
	out := []MitreDashboardBucket{}
	var query string
	if daily {
		query = fmt.Sprintf(`
SELECT to_char(created_at, 'YYYY-MM-DD') AS label, COUNT(*) AS total
FROM %s
WHERE ($1<=0 OR task_id=$1)%s
GROUP BY label
ORDER BY label DESC
LIMIT 14`, cfg.MappingTable, cfg.DomainFilter)
	} else {
		query = fmt.Sprintf(`
SELECT COALESCE(NULLIF(%s, ''), 'unspecified') AS label, COUNT(*) AS total
FROM %s
WHERE ($1<=0 OR task_id=$1)%s
GROUP BY label
ORDER BY total DESC, label
LIMIT 10`, column, cfg.MappingTable, cfg.DomainFilter)
	}
	rows, err := d.Query(query, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var bucket MitreDashboardBucket
		if err := rows.Scan(&bucket.Label, &bucket.Count); err != nil {
			return out, err
		}
		out = append(out, bucket)
	}
	return out, rows.Err()
}

func (d *DB) mitreDashboardRecentActivity(taskID int64) ([]MitreDashboardActivity, error) {
	out := []MitreDashboardActivity{}
	parts := []string{}
	for _, cfg := range mitreDashboardConfigs {
		if !cfg.IncludeInTotals {
			continue
		}
		parts = append(parts, fmt.Sprintf(`
SELECT '%s'::text AS framework, %s AS object_id, %s AS object, status, source, task_id, created_at
FROM %s`, cfg.Key, cfg.ObjectIDColumn, cfg.ObjectNameColumn, cfg.MappingTable))
	}
	query := `SELECT framework, object_id, object, status, source, task_id, created_at FROM (` +
		strings.Join(parts, " UNION ALL ") +
		`) activity WHERE ($1<=0 OR task_id=$1) ORDER BY created_at DESC LIMIT 12`
	rows, err := d.Query(query, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item MitreDashboardActivity
		var created time.Time
		if err := rows.Scan(&item.Framework, &item.ObjectID, &item.Object, &item.Status, &item.Source, &item.TaskID, &created); err != nil {
			return out, err
		}
		item.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, item)
	}
	return out, rows.Err()
}
