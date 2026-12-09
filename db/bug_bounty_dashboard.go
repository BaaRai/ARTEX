package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type BugBountyDashboardBucket struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

type BugBountyDashboardModule struct {
	Key             string                     `json:"key"`
	Label           string                     `json:"label"`
	Records         int64                      `json:"records"`
	DistinctObjects int64                      `json:"distinct_objects"`
	HighConfidence  int64                      `json:"high_confidence"`
	Confirmed       int64                      `json:"confirmed"`
	BountyTotal     float64                    `json:"bounty_total"`
	LastActivityAt  *string                    `json:"last_activity_at"`
	Statuses        []BugBountyDashboardBucket `json:"statuses"`
	Severities      []BugBountyDashboardBucket `json:"severities"`
	Sources         []BugBountyDashboardBucket `json:"sources"`
	Segments        []BugBountyDashboardBucket `json:"segments"`
	Daily           []BugBountyDashboardBucket `json:"daily"`
}

type BugBountyDashboardProgram struct {
	Key              string  `json:"key"`
	Name             string  `json:"name"`
	Platform         string  `json:"platform"`
	Model            string  `json:"model"`
	Status           string  `json:"status"`
	SafeHarbor       string  `json:"safe_harbor"`
	DisclosurePolicy string  `json:"disclosure_policy"`
	Currency         string  `json:"currency"`
	MinBounty        float64 `json:"min_bounty"`
	MaxBounty        float64 `json:"max_bounty"`
	Source           string  `json:"source"`
}

type BugBountyDashboardAsset struct {
	ProgramKey  string `json:"program_key"`
	Asset       string `json:"asset"`
	AssetType   string `json:"asset_type"`
	Status      string `json:"status"`
	MaxSeverity string `json:"max_severity"`
	Source      string `json:"source"`
	TaskID      int64  `json:"task_id"`
	CreatedAt   string `json:"created_at"`
}

type BugBountyDashboardReward struct {
	Code              string  `json:"code"`
	Label             string  `json:"label"`
	Category          string  `json:"category"`
	DomainTier        string  `json:"domain_tier"`
	InformationTier   string  `json:"information_tier"`
	ActionCriticality string  `json:"action_criticality"`
	MinAmount         float64 `json:"min_amount"`
	MaxAmount         float64 `json:"max_amount"`
	Source            string  `json:"source"`
}

type BugBountyDashboardActivity struct {
	Module    string `json:"module"`
	ObjectID  string `json:"object_id"`
	Object    string `json:"object"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	TaskID    int64  `json:"task_id"`
	CreatedAt string `json:"created_at"`
}

type BugBountyDashboardStats struct {
	GeneratedAt    time.Time                    `json:"generated_at"`
	TotalPrograms  int64                        `json:"total_programs"`
	TotalAssets    int64                        `json:"total_assets"`
	TotalReports   int64                        `json:"total_reports"`
	TriagedReports int64                        `json:"triaged_reports"`
	AwardedReports int64                        `json:"awarded_reports"`
	BountyTotal    float64                      `json:"bounty_total"`
	ActiveModules  int64                        `json:"active_modules"`
	Modules        []BugBountyDashboardModule   `json:"modules"`
	Programs       []BugBountyDashboardProgram  `json:"programs"`
	Assets         []BugBountyDashboardAsset    `json:"assets"`
	Rewards        []BugBountyDashboardReward   `json:"rewards"`
	RecentActivity []BugBountyDashboardActivity `json:"recent_activity"`
}

type bugBountyDashboardConfig struct {
	Key              string
	Label            string
	Table            string
	Alias            string
	ObjectIDColumn   string
	ObjectNameColumn string
	SegmentColumn    string
	SeverityColumn   string
	ConfidenceColumn string
	AmountColumn     string
	ConfirmedExpr    string
	Filter           string
	IncludeGlobal    bool
}

var bugBountyDashboardConfigs = []bugBountyDashboardConfig{
	{
		Key: "programs", Label: "Program models", Table: "bugbounty_programs p", Alias: "p",
		ObjectIDColumn: "key", ObjectNameColumn: "name", SegmentColumn: "platform",
		ConfidenceColumn: "0", AmountColumn: "bounty_max", ConfirmedExpr: "lower(p.status)='active'",
		IncludeGlobal: true,
	},
	{
		Key: "scope", Label: "Scope assets", Table: "bugbounty_scope_assets s", Alias: "s",
		ObjectIDColumn: "asset", ObjectNameColumn: "asset", SegmentColumn: "asset_type",
		SeverityColumn: "max_severity", ConfidenceColumn: "0", AmountColumn: "0",
		ConfirmedExpr: "lower(s.status) IN ('in_scope','bounty_eligible')",
		IncludeGlobal: true,
	},
	{
		Key: "reports", Label: "Reports", Table: "bugbounty_reports r", Alias: "r",
		ObjectIDColumn: "report_key", ObjectNameColumn: "title", SegmentColumn: "category",
		SeverityColumn: "severity", ConfidenceColumn: "confidence", AmountColumn: "bounty_amount",
		ConfirmedExpr: "lower(r.status) IN ('resolved','closed','bounty_awarded')",
	},
	{
		Key: "hackerone", Label: "HackerOne", Table: "bugbounty_reports r", Alias: "r",
		ObjectIDColumn: "report_key", ObjectNameColumn: "title", SegmentColumn: "category",
		SeverityColumn: "severity", ConfidenceColumn: "confidence", AmountColumn: "bounty_amount",
		ConfirmedExpr: "lower(r.status) IN ('resolved','closed','bounty_awarded')",
		Filter:        " AND EXISTS (SELECT 1 FROM bugbounty_programs p WHERE p.key=r.program_key AND lower(p.platform)='hackerone')",
	},
	{
		Key: "google-vrp", Label: "Google VRP", Table: "bugbounty_reports r", Alias: "r",
		ObjectIDColumn: "report_key", ObjectNameColumn: "title", SegmentColumn: "domain_tier",
		SeverityColumn: "severity", ConfidenceColumn: "confidence", AmountColumn: "bounty_amount",
		ConfirmedExpr: "lower(r.status) IN ('resolved','closed','bounty_awarded')",
		Filter:        " AND EXISTS (SELECT 1 FROM bugbounty_programs p WHERE p.key=r.program_key AND lower(p.platform)='google-vrp')",
	},
	{
		Key: "triage", Label: "Triage", Table: "bugbounty_reports r", Alias: "r",
		ObjectIDColumn: "report_key", ObjectNameColumn: "title", SegmentColumn: "triage_state",
		SeverityColumn: "severity", ConfidenceColumn: "confidence", AmountColumn: "bounty_amount",
		ConfirmedExpr: "lower(r.status) IN ('resolved','closed','bounty_awarded')",
		Filter:        " AND lower(r.triage_state) NOT IN ('','untriaged')",
	},
	{
		Key: "bounties", Label: "Bounties", Table: "bugbounty_reports r", Alias: "r",
		ObjectIDColumn: "report_key", ObjectNameColumn: "title", SegmentColumn: "severity",
		SeverityColumn: "severity", ConfidenceColumn: "confidence", AmountColumn: "bounty_amount",
		ConfirmedExpr: "lower(r.status) IN ('resolved','closed','bounty_awarded')",
		Filter:        " AND COALESCE(r.bounty_amount,0)>0",
	},
	{
		Key: "disclosure", Label: "Disclosure", Table: "bugbounty_reports r", Alias: "r",
		ObjectIDColumn: "report_key", ObjectNameColumn: "title", SegmentColumn: "disclosure_state",
		SeverityColumn: "severity", ConfidenceColumn: "confidence", AmountColumn: "bounty_amount",
		ConfirmedExpr: "lower(r.status) IN ('resolved','closed','bounty_awarded')",
		Filter:        " AND lower(r.disclosure_state) NOT IN ('','private')",
	},
}

func (c bugBountyDashboardConfig) scopeClause() string {
	if c.IncludeGlobal {
		return fmt.Sprintf("($1<=0 OR %s.task_id=$1 OR %s.task_id=0)", c.Alias, c.Alias)
	}
	return fmt.Sprintf("($1<=0 OR %s.task_id=$1)", c.Alias)
}

func (d *DB) BugBountyDashboardStats(taskID int64) (BugBountyDashboardStats, error) {
	out := BugBountyDashboardStats{
		GeneratedAt:    time.Now().UTC(),
		Modules:        []BugBountyDashboardModule{},
		Programs:       []BugBountyDashboardProgram{},
		Assets:         []BugBountyDashboardAsset{},
		Rewards:        []BugBountyDashboardReward{},
		RecentActivity: []BugBountyDashboardActivity{},
	}
	for _, cfg := range bugBountyDashboardConfigs {
		module := BugBountyDashboardModule{
			Key: cfg.Key, Label: cfg.Label,
			Statuses: []BugBountyDashboardBucket{}, Severities: []BugBountyDashboardBucket{},
			Sources: []BugBountyDashboardBucket{}, Segments: []BugBountyDashboardBucket{},
			Daily: []BugBountyDashboardBucket{},
		}
		query := fmt.Sprintf(`
SELECT COUNT(*), COUNT(DISTINCT %s.%s),
 COALESCE(SUM(CASE WHEN %s >= 0.7 THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN %s THEN 1 ELSE 0 END),0),
 COALESCE(SUM(COALESCE(%s,0)),0), MAX(%s.created_at)
FROM %s
WHERE %s%s`,
			cfg.Alias, cfg.ObjectIDColumn, cfg.ConfidenceColumn, cfg.ConfirmedExpr, cfg.AmountColumn,
			cfg.Alias, cfg.Table, cfg.scopeClause(), cfg.Filter)
		var last sql.NullTime
		if err := d.QueryRow(query, taskID).Scan(
			&module.Records, &module.DistinctObjects, &module.HighConfidence,
			&module.Confirmed, &module.BountyTotal, &last,
		); err != nil {
			return out, err
		}
		if last.Valid {
			formatted := last.Time.UTC().Format(time.RFC3339)
			module.LastActivityAt = &formatted
		}
		var err error
		if module.Statuses, err = d.bugBountyDashboardBuckets(taskID, cfg, "status", false); err != nil {
			return out, err
		}
		if module.Sources, err = d.bugBountyDashboardBuckets(taskID, cfg, "source", false); err != nil {
			return out, err
		}
		if module.Segments, err = d.bugBountyDashboardBuckets(taskID, cfg, cfg.SegmentColumn, false); err != nil {
			return out, err
		}
		if cfg.SeverityColumn != "" {
			if module.Severities, err = d.bugBountyDashboardBuckets(taskID, cfg, cfg.SeverityColumn, false); err != nil {
				return out, err
			}
		}
		if module.Daily, err = d.bugBountyDashboardBuckets(taskID, cfg, "created_at", true); err != nil {
			return out, err
		}
		out.Modules = append(out.Modules, module)
		if module.Records > 0 {
			out.ActiveModules++
		}
	}
	var err error
	if out.TotalPrograms, err = d.bugBountyDashboardCount(taskID, "bugbounty_programs p", "p", true); err != nil {
		return out, err
	}
	if out.TotalAssets, err = d.bugBountyDashboardCount(taskID, "bugbounty_scope_assets s", "s", true); err != nil {
		return out, err
	}
	if err := d.QueryRow(`
SELECT COUNT(*),
 COALESCE(SUM(CASE WHEN lower(triage_state) NOT IN ('','untriaged') THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN COALESCE(bounty_amount,0)>0 THEN 1 ELSE 0 END),0),
 COALESCE(SUM(COALESCE(bounty_amount,0)),0)
FROM bugbounty_reports r
WHERE ($1<=0 OR r.task_id=$1)`, taskID).Scan(
		&out.TotalReports, &out.TriagedReports, &out.AwardedReports, &out.BountyTotal,
	); err != nil {
		return out, err
	}
	if out.Programs, err = d.bugBountyDashboardPrograms(taskID); err != nil {
		return out, err
	}
	if out.Assets, err = d.bugBountyDashboardAssets(taskID); err != nil {
		return out, err
	}
	if out.Rewards, err = d.bugBountyDashboardRewards(); err != nil {
		return out, err
	}
	if out.RecentActivity, err = d.bugBountyDashboardRecentActivity(taskID); err != nil {
		return out, err
	}
	return out, nil
}

func (d *DB) bugBountyDashboardCount(taskID int64, table, alias string, includeGlobal bool) (int64, error) {
	clause := fmt.Sprintf("($1<=0 OR %s.task_id=$1)", alias)
	if includeGlobal {
		clause = fmt.Sprintf("($1<=0 OR %s.task_id=$1 OR %s.task_id=0)", alias, alias)
	}
	var count int64
	err := d.QueryRow(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE %s`, table, clause), taskID).Scan(&count)
	return count, err
}

func (d *DB) bugBountyDashboardBuckets(taskID int64, cfg bugBountyDashboardConfig, column string, daily bool) ([]BugBountyDashboardBucket, error) {
	out := []BugBountyDashboardBucket{}
	if column == "" {
		return out, nil
	}
	var query string
	if daily {
		query = fmt.Sprintf(`
SELECT to_char(%s.created_at, 'YYYY-MM-DD') AS label, COUNT(*) AS total
FROM %s
WHERE %s%s
GROUP BY label
ORDER BY label DESC
LIMIT 14`, cfg.Alias, cfg.Table, cfg.scopeClause(), cfg.Filter)
	} else {
		query = fmt.Sprintf(`
SELECT COALESCE(NULLIF(%s.%s, ''), 'unspecified') AS label, COUNT(*) AS total
FROM %s
WHERE %s%s
GROUP BY label
ORDER BY total DESC, label
LIMIT 10`, cfg.Alias, column, cfg.Table, cfg.scopeClause(), cfg.Filter)
	}
	rows, err := d.Query(query, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var bucket BugBountyDashboardBucket
		if err := rows.Scan(&bucket.Label, &bucket.Count); err != nil {
			return out, err
		}
		out = append(out, bucket)
	}
	return out, rows.Err()
}

func (d *DB) bugBountyDashboardPrograms(taskID int64) ([]BugBountyDashboardProgram, error) {
	out := []BugBountyDashboardProgram{}
	rows, err := d.Query(`
SELECT key,name,platform,model,status,safe_harbor,disclosure_policy,bounty_currency,
 bounty_min,bounty_max,source
FROM bugbounty_programs p
WHERE ($1<=0 OR p.task_id=$1 OR p.task_id=0)
ORDER BY platform,name
LIMIT 100`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item BugBountyDashboardProgram
		if err := rows.Scan(&item.Key, &item.Name, &item.Platform, &item.Model, &item.Status,
			&item.SafeHarbor, &item.DisclosurePolicy, &item.Currency, &item.MinBounty,
			&item.MaxBounty, &item.Source); err != nil {
			return out, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *DB) bugBountyDashboardAssets(taskID int64) ([]BugBountyDashboardAsset, error) {
	out := []BugBountyDashboardAsset{}
	rows, err := d.Query(`
SELECT s.task_id,s.program_key,s.asset,s.asset_type,s.status,s.max_severity,s.source,s.created_at
FROM bugbounty_scope_assets s
WHERE ($1<=0 OR s.task_id=$1 OR s.task_id=0)
ORDER BY s.created_at DESC
LIMIT 12`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item BugBountyDashboardAsset
		var created time.Time
		if err := rows.Scan(&item.TaskID, &item.ProgramKey, &item.Asset, &item.AssetType,
			&item.Status, &item.MaxSeverity, &item.Source, &created); err != nil {
			return out, err
		}
		item.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *DB) bugBountyDashboardRewards() ([]BugBountyDashboardReward, error) {
	out := []BugBountyDashboardReward{}
	rows, err := d.Query(`
SELECT code,label,category,domain_tier,information_tier,action_criticality,min_amount,max_amount,source
FROM bugbounty_reward_tiers
ORDER BY code`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item BugBountyDashboardReward
		if err := rows.Scan(&item.Code, &item.Label, &item.Category, &item.DomainTier,
			&item.InformationTier, &item.ActionCriticality, &item.MinAmount, &item.MaxAmount,
			&item.Source); err != nil {
			return out, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *DB) bugBountyDashboardRecentActivity(taskID int64) ([]BugBountyDashboardActivity, error) {
	out := []BugBountyDashboardActivity{}
	parts := make([]string, 0, len(bugBountyDashboardConfigs))
	for _, cfg := range bugBountyDashboardConfigs {
		parts = append(parts, fmt.Sprintf(`
SELECT '%s'::text AS module, %s.%s AS object_id, %s.%s AS object, %s.status, %s.source, %s.task_id, %s.created_at
FROM %s
WHERE 1=1%s`, cfg.Key, cfg.Alias, cfg.ObjectIDColumn, cfg.Alias, cfg.ObjectNameColumn,
			cfg.Alias, cfg.Alias, cfg.Alias, cfg.Alias, cfg.Table, cfg.Filter))
	}
	query := `SELECT module,object_id,object,status,source,task_id,created_at FROM (` +
		strings.Join(parts, " UNION ALL ") +
		`) activity WHERE ($1<=0 OR task_id=$1 OR task_id=0) ORDER BY created_at DESC LIMIT 12`
	rows, err := d.Query(query, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item BugBountyDashboardActivity
		var created time.Time
		if err := rows.Scan(&item.Module, &item.ObjectID, &item.Object, &item.Status,
			&item.Source, &item.TaskID, &created); err != nil {
			return out, err
		}
		item.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, item)
	}
	return out, rows.Err()
}
