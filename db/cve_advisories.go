package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/vulnfeed"
)

// =====================================================================
// Runtime vulnerability advisories (cve_advisories, cve_asset_candidates,
// vulnfeed_cursor). See db/migrations/0051_cve_advisories.sql.
//
// These rows are written by the vuln-feed watcher in server/vulnfeed_watch.go,
// never by a worker, and never promoted to a finding: a row records that a CVE
// is public and which products it names, not that this target is affected.
// =====================================================================

// CVEAdvisory is one row in cve_advisories.
type CVEAdvisory struct {
	CVEID  string
	Source string

	Published *time.Time
	Modified  *time.Time

	Vendor  string
	Product string
	Summary string
	CWEs    []string
	CPEs    []string

	InKEV             bool
	KEVDateAdded      *time.Time
	KEVRequiredAction string
	KEVRansomware     bool

	CVSS *float64

	Raw json.RawMessage
}

// CVECandidate is one row in cve_asset_candidates: a feed advisory matched
// against one asset's stored fingerprint.
type CVECandidate struct {
	AssetID   int64
	CVEID     string
	Source    string
	MatchKind string
	MatchedOn string
}

// FingerprintAsset is an asset row the watcher tries to match against the
// feeds. OpenPorts carries the widened {port, service, product, version, cpe}
// entries that agent/scan_ingest.go now stores; Technologies carries the bare
// httpx technology names.
type FingerprintAsset struct {
	ID           int64
	IP           string
	Domain       string
	URL          string
	OpenPorts    []map[string]any
	Technologies []string
}

// Label returns a short human identifier for the asset, used in log lines.
func (f FingerprintAsset) Label() string {
	switch {
	case f.URL != "":
		return f.URL
	case f.Domain != "":
		return f.Domain
	case f.IP != "":
		return f.IP
	default:
		return fmt.Sprintf("asset#%d", f.ID)
	}
}

// CVEAdvisoryStore operates on the vulnerability feed tables.
type CVEAdvisoryStore struct {
	db *DB
	tx *sql.Tx
}

// CVEAdvisories returns the advisory store.
func (d *DB) CVEAdvisories() *CVEAdvisoryStore {
	return &CVEAdvisoryStore{db: d}
}

func (s *CVEAdvisoryStore) advisoryExecer() advisoryExecer {
	if s.tx != nil {
		return s.tx
	}
	return s.db
}

// advisoryExecer is the shared surface of *sql.DB and *sql.Tx.
type advisoryExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// UpsertAdvisories stores feed advisories, keyed on (cve_id, source).
//
// A feed that omits a field leaves the stored value alone rather than
// blanking it, so a later KEV refresh cannot erase a product name an earlier
// cvelist record supplied. last_seen always advances: it is when the watcher
// last confirmed the record, not when it first appeared.
func (s *CVEAdvisoryStore) UpsertAdvisories(ctx context.Context, advisories []vulnfeed.Advisory) (stored int, fresh []string, err error) {
	if len(advisories) == 0 {
		return 0, nil, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	stored = 0
	for _, advisory := range advisories {
		id := strings.ToUpper(strings.TrimSpace(advisory.CVEID))
		if id == "" {
			continue
		}
		args := []any{
			id,
			string(advisory.Source),
			nullableTime(advisory.Published),
			nullableTime(advisory.Modified),
			strings.TrimSpace(advisory.Vendor),
			strings.TrimSpace(advisory.Product),
			advisory.Summary,
			stringArray(advisory.CWEs),
			stringArray(advisory.CPEs),
			advisory.InKEV,
			nullableDate(advisory.KEVDateAdded),
			advisory.KEVRequiredAction,
			advisory.KEVRansomware,
			nullableFloat(advisory.CVSS, advisory.HasCVSS),
			rawJSON(advisory.Raw),
		}
		// xmax = 0 is how PostgreSQL reports that an ON CONFLICT row was inserted
		// rather than updated: on an update the row carries the updating
		// transaction's id. The watcher notifies on new rows only, so a refresh of
		// the whole catalogue does not re-announce what it already knew.
		var inserted bool
		if err := tx.QueryRowContext(ctx, `
INSERT INTO cve_advisories(
    cve_id, source, published, modified, vendor, product, summary,
    cwes, cpes, in_kev, kev_date_added, kev_required_action,
    kev_ransomware, cvss, raw
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::text[],$9::text[],$10,$11,$12,$13,$14,$15)
ON CONFLICT (cve_id, source) DO UPDATE SET
    published           = COALESCE(EXCLUDED.published, cve_advisories.published),
    modified            = COALESCE(EXCLUDED.modified, cve_advisories.modified),
    vendor              = COALESCE(NULLIF(EXCLUDED.vendor, ''), cve_advisories.vendor),
    product             = COALESCE(NULLIF(EXCLUDED.product, ''), cve_advisories.product),
    summary             = CASE WHEN EXCLUDED.summary <> '' THEN EXCLUDED.summary ELSE cve_advisories.summary END,
    cwes                = CASE WHEN array_length(EXCLUDED.cwes, 1) > 0 THEN EXCLUDED.cwes ELSE cve_advisories.cwes END,
    cpes                = CASE WHEN array_length(EXCLUDED.cpes, 1) > 0 THEN EXCLUDED.cpes ELSE cve_advisories.cpes END,
    in_kev              = cve_advisories.in_kev OR EXCLUDED.in_kev,
    kev_date_added      = COALESCE(EXCLUDED.kev_date_added, cve_advisories.kev_date_added),
    kev_required_action = COALESCE(NULLIF(EXCLUDED.kev_required_action, ''), cve_advisories.kev_required_action),
    kev_ransomware      = cve_advisories.kev_ransomware OR EXCLUDED.kev_ransomware,
    cvss                = COALESCE(EXCLUDED.cvss, cve_advisories.cvss),
    raw                 = COALESCE(EXCLUDED.raw, cve_advisories.raw),
    last_seen           = now()
RETURNING (xmax = 0) AS inserted`, args...).Scan(&inserted); err != nil {
			return stored, fresh, fmt.Errorf("db: upsert advisory %s: %w", id, err)
		}
		stored++
		if inserted {
			fresh = append(fresh, id)
		}
	}
	if err := tx.Commit(); err != nil {
		return stored, fresh, err
	}
	return stored, fresh, nil
}

// SyncKEVPresence marks which stored advisories the current KEV catalogue still
// lists. KEV rows absent from a fresh catalogue are cleared, so a retracted or
// corrected entry stops being presented as known-exploited.
func (s *CVEAdvisoryStore) SyncKEVPresence(ctx context.Context, currentKEVCVEs []string) (int, error) {
	result, err := s.advisoryExecer().ExecContext(ctx, `
UPDATE cve_advisories
SET in_kev = (cve_id = ANY($1::text[])), last_seen = now()
WHERE source = 'kev'`, stringArray(currentKEVCVEs))
	if err != nil {
		return 0, err
	}
	n, _ := result.RowsAffected()
	return int(n), nil
}

// UpsertCandidates records feed matches against assets. Re-matching the same
// asset, CVE, source and kind only refreshes last_seen.
func (s *CVEAdvisoryStore) UpsertCandidates(ctx context.Context, candidates []CVECandidate) (int, error) {
	if len(candidates) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	stored := 0
	for _, candidate := range candidates {
		if candidate.AssetID == 0 || strings.TrimSpace(candidate.CVEID) == "" {
			continue
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO cve_asset_candidates(asset_id, cve_id, source, match_kind, matched_on)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (asset_id, cve_id, source, match_kind) DO UPDATE SET
    matched_on = EXCLUDED.matched_on,
    last_seen  = now()`,
			candidate.AssetID,
			strings.ToUpper(strings.TrimSpace(candidate.CVEID)),
			candidate.Source,
			candidate.MatchKind,
			strings.TrimSpace(candidate.MatchedOn))
		if err != nil {
			return stored, fmt.Errorf("db: upsert candidate asset %d %s: %w", candidate.AssetID, candidate.CVEID, err)
		}
		stored++
	}
	if err := tx.Commit(); err != nil {
		return stored, err
	}
	return stored, nil
}

// ListFingerprintAssets returns up to limit assets that carry a fingerprint the
// watcher can match: open ports with a product, version or CPE, or detected
// technologies. Most recently seen first, so an active engagement is matched
// before a stale row.
func (s *CVEAdvisoryStore) ListFingerprintAssets(ctx context.Context, limit int) ([]FingerprintAsset, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.advisoryExecer().QueryContext(ctx, `
SELECT id, COALESCE(ip,''), COALESCE(domain,''), COALESCE(url,''),
       array_to_json(open_ports)::text, array_to_json(technologies)::text
FROM assets
WHERE (open_ports IS NOT NULL AND open_ports <> '{}'::jsonb[])
   OR (technologies IS NOT NULL AND array_length(technologies, 1) > 0)
ORDER BY last_seen DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []FingerprintAsset
	for rows.Next() {
		var (
			asset    FingerprintAsset
			portsRaw []byte
			techsRaw []byte
		)
		// Both arrays go over the wire as JSON text, the same way the asset
		// scan path reads them: a Postgres array does not scan into a Go slice.
		if err := rows.Scan(&asset.ID, &asset.IP, &asset.Domain, &asset.URL, &portsRaw, &techsRaw); err != nil {
			return nil, err
		}
		unmarshalIfPresent(portsRaw, &asset.OpenPorts)
		unmarshalIfPresent(techsRaw, &asset.Technologies)
		out = append(out, asset)
	}
	return out, rows.Err()
}

// ListAdvisoriesForProducts returns stored advisories whose vendor and product
// match any of the given names, case-insensitively. This is the local match:
// it needs no outbound call, so it runs on every tick while the NVD and OSV
// queries are rate limited.
func (s *CVEAdvisoryStore) ListAdvisoriesForProducts(ctx context.Context, products []string, limit int) ([]CVEAdvisory, error) {
	names := make([]string, 0, len(products))
	seen := map[string]bool{}
	for _, p := range products {
		normalized := strings.ToLower(strings.TrimSpace(p))
		if normalized == "" || seen[normalized] {
			continue
		}
		seen[normalized] = true
		names = append(names, normalized)
	}
	if len(names) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.advisoryExecer().QueryContext(ctx, `
SELECT cve_id, source, published, modified, vendor, product, summary,
       array_to_json(cwes)::text, array_to_json(cpes)::text,
       in_kev, kev_date_added, kev_required_action, kev_ransomware, cvss, raw
FROM cve_advisories
WHERE lower(vendor) = ANY($1::text[]) OR lower(product) = ANY($1::text[])
ORDER BY in_kev DESC, published DESC NULLS LAST
LIMIT $2`, stringArray(names), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CVEAdvisory
	for rows.Next() {
		var (
			advisory CVEAdvisory
			cwesRaw  []byte
			cpesRaw  []byte
			rawBuf   []byte
		)
		err := rows.Scan(
			&advisory.CVEID, &advisory.Source,
			&advisory.Published, &advisory.Modified,
			&advisory.Vendor, &advisory.Product, &advisory.Summary,
			&cwesRaw, &cpesRaw,
			&advisory.InKEV, &advisory.KEVDateAdded, &advisory.KEVRequiredAction,
			&advisory.KEVRansomware, &advisory.CVSS, &rawBuf,
		)
		if err != nil {
			return nil, err
		}
		unmarshalIfPresent(cwesRaw, &advisory.CWEs)
		unmarshalIfPresent(cpesRaw, &advisory.CPEs)
		// raw is nullable; scanning into a []byte keeps a NULL as nil rather
		// than failing the scan into json.RawMessage.
		advisory.Raw = json.RawMessage(rawBuf)
		out = append(out, advisory)
	}
	return out, rows.Err()
}

// GetVulnfeedCursor reads a feed's polling cursor, or "" when it has never run.
func (s *CVEAdvisoryStore) GetVulnfeedCursor(ctx context.Context, feed string) (string, error) {
	var cursor string
	err := s.advisoryExecer().QueryRowContext(ctx,
		`SELECT cursor FROM vulnfeed_cursor WHERE feed = $1`, feed).Scan(&cursor)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return cursor, err
}

// SetVulnfeedCursor stores a feed's polling cursor.
func (s *CVEAdvisoryStore) SetVulnfeedCursor(ctx context.Context, feed, cursor string) error {
	_, err := s.advisoryExecer().ExecContext(ctx, `
INSERT INTO vulnfeed_cursor(feed, cursor, updated_at)
VALUES ($1,$2,now())
ON CONFLICT (feed) DO UPDATE SET cursor = EXCLUDED.cursor, updated_at = now()`,
		feed, cursor)
	return err
}

// nullableTime converts a zero time to NULL.
func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// nullableDate parses a YYYY-MM-DD feed date into a nullable DATE value.
func nullableDate(value string) any {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	t, err := time.Parse("2006-01-02", value)
	if err != nil {
		return nil
	}
	return t
}

// nullableFloat converts a score to NULL when the feed supplied none.
func nullableFloat(score float64, present bool) any {
	if !present {
		return nil
	}
	return score
}

// stringArray converts a nil or empty slice to an empty Postgres text array.
func stringArray(values []string) any {
	if len(values) == 0 {
		return []string{}
	}
	return values
}

// rawJSON stores the feed's own record, or NULL when there is none.
func rawJSON(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	return []byte(raw)
}
