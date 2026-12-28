package db

import (
	"fmt"
	"time"

	"github.com/Autumn-27/artex/bugbounty"
)

func (d *DB) ListBugBountyPrograms(taskID int64) ([]bugbounty.Program, error) {
	rows, err := d.Query(`
SELECT key,name,platform,model,status,safe_harbor,disclosure_policy,bounty_currency,
 bounty_min,bounty_max,source
FROM bugbounty_programs p
WHERE p.task_id=0 OR ($1>0 AND p.task_id=$1)
ORDER BY platform,name
LIMIT 200`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []bugbounty.Program{}
	for rows.Next() {
		var item bugbounty.Program
		if err := rows.Scan(&item.Key, &item.Name, &item.Platform, &item.Model, &item.Status,
			&item.SafeHarbor, &item.DisclosurePolicy, &item.Currency, &item.MinBounty,
			&item.MaxBounty, &item.Source); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *DB) ListBugBountyRewards() ([]bugbounty.RewardTier, error) {
	rows, err := d.Query(`
SELECT code,label,category,domain_tier,information_tier,action_criticality,min_amount,max_amount,source
FROM bugbounty_reward_tiers
ORDER BY code`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []bugbounty.RewardTier{}
	for rows.Next() {
		var item bugbounty.RewardTier
		if err := rows.Scan(&item.Code, &item.Label, &item.Category, &item.DomainTier,
			&item.InformationTier, &item.ActionCriticality, &item.MinAmount, &item.MaxAmount,
			&item.Source); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *DB) SaveBugBountyScopeAsset(asset *bugbounty.ScopeAsset) (int64, error) {
	if asset == nil || asset.TaskID <= 0 {
		return 0, fmt.Errorf("scope asset requires a positive task id")
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO bugbounty_scope_assets(task_id,program_key,asset,asset_type,status,max_severity,notes,source)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(task_id,program_key,asset) DO UPDATE SET
 asset_type=EXCLUDED.asset_type,status=EXCLUDED.status,max_severity=EXCLUDED.max_severity,
 notes=EXCLUDED.notes,source=EXCLUDED.source,updated_at=now()
RETURNING id`,
		asset.TaskID, asset.ProgramKey, asset.Asset, asset.AssetType, asset.Status,
		asset.MaxSeverity, asset.Notes, asset.Source).Scan(&id)
	return id, err
}

func scanBugBountyScopeAsset(rows interface{ Scan(...any) error }) (*bugbounty.ScopeAsset, error) {
	var item bugbounty.ScopeAsset
	var created time.Time
	if err := rows.Scan(&item.ID, &item.TaskID, &item.ProgramKey, &item.Asset, &item.AssetType,
		&item.Status, &item.MaxSeverity, &item.Notes, &item.Source, &created); err != nil {
		return nil, err
	}
	item.CreatedAt = created.UTC().Format(time.RFC3339)
	return &item, nil
}

func (d *DB) ListBugBountyScopeAssets(taskID int64, programKey string) ([]bugbounty.ScopeAsset, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("scope asset listing requires a positive task id")
	}
	rows, err := d.Query(`
SELECT id,task_id,program_key,asset,asset_type,status,max_severity,notes,source,created_at
FROM bugbounty_scope_assets
WHERE task_id=$1 AND ($2='' OR program_key=$2)
ORDER BY created_at DESC,id DESC
LIMIT 500`, taskID, programKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []bugbounty.ScopeAsset{}
	for rows.Next() {
		item, err := scanBugBountyScopeAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (d *DB) SaveBugBountyReport(report *bugbounty.Report) (int64, error) {
	if report == nil || report.TaskID <= 0 {
		return 0, fmt.Errorf("report requires a positive task id")
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO bugbounty_reports(task_id,report_key,program_key,title,category,severity,status,
 triage_state,information_tier,action_criticality,domain_tier,disclosure_state,bounty_amount,confidence,source)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
ON CONFLICT(task_id,report_key) DO UPDATE SET
 program_key=EXCLUDED.program_key,title=EXCLUDED.title,category=EXCLUDED.category,severity=EXCLUDED.severity,
 status=EXCLUDED.status,triage_state=EXCLUDED.triage_state,information_tier=EXCLUDED.information_tier,
 action_criticality=EXCLUDED.action_criticality,domain_tier=EXCLUDED.domain_tier,
 disclosure_state=EXCLUDED.disclosure_state,bounty_amount=EXCLUDED.bounty_amount,
 confidence=EXCLUDED.confidence,source=EXCLUDED.source,updated_at=now()
RETURNING id`,
		report.TaskID, report.ReportKey, report.ProgramKey, report.Title, report.Category,
		report.Severity, report.Status, report.TriageState, report.InformationTier,
		report.ActionCriticality, report.DomainTier, report.DisclosureState, report.BountyAmount,
		report.Confidence, report.Source).Scan(&id)
	return id, err
}

func scanBugBountyReport(rows interface{ Scan(...any) error }) (*bugbounty.Report, error) {
	var item bugbounty.Report
	var created time.Time
	if err := rows.Scan(&item.ID, &item.TaskID, &item.ReportKey, &item.ProgramKey, &item.Title,
		&item.Category, &item.Severity, &item.Status, &item.TriageState, &item.InformationTier,
		&item.ActionCriticality, &item.DomainTier, &item.DisclosureState, &item.BountyAmount,
		&item.Confidence, &item.Source, &created); err != nil {
		return nil, err
	}
	item.CreatedAt = created.UTC().Format(time.RFC3339)
	return &item, nil
}

func (d *DB) ListBugBountyReports(taskID int64, programKey string) ([]bugbounty.Report, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("report listing requires a positive task id")
	}
	rows, err := d.Query(`
SELECT id,task_id,report_key,program_key,title,category,severity,status,triage_state,
 information_tier,action_criticality,domain_tier,disclosure_state,bounty_amount,confidence,source,created_at
FROM bugbounty_reports
WHERE task_id=$1 AND ($2='' OR program_key=$2)
ORDER BY created_at DESC,id DESC
LIMIT 500`, taskID, programKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []bugbounty.Report{}
	for rows.Next() {
		item, err := scanBugBountyReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (d *DB) UpdateBugBountyReportTriage(taskID int64, reportKey, status, triageState string) error {
	if taskID <= 0 {
		return fmt.Errorf("report update requires a positive task id")
	}
	return oneRow(d.Exec(`
UPDATE bugbounty_reports
SET status=$3,triage_state=$4,updated_at=now()
WHERE task_id=$1 AND report_key=$2`, taskID, reportKey, status, triageState))
}

func (d *DB) AwardBugBountyReport(taskID int64, reportKey string, amount float64) error {
	if taskID <= 0 {
		return fmt.Errorf("report award requires a positive task id")
	}
	return oneRow(d.Exec(`
UPDATE bugbounty_reports
SET bounty_amount=$3,status=CASE WHEN $3>0 THEN 'bounty_awarded' ELSE status END,updated_at=now()
WHERE task_id=$1 AND report_key=$2`, taskID, reportKey, amount))
}

func (d *DB) SetBugBountyReportDisclosure(taskID int64, reportKey, state string) error {
	if taskID <= 0 {
		return fmt.Errorf("report disclosure update requires a positive task id")
	}
	return oneRow(d.Exec(`
UPDATE bugbounty_reports
SET disclosure_state=$3,updated_at=now()
WHERE task_id=$1 AND report_key=$2`, taskID, reportKey, state))
}


