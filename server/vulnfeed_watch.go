package server

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/vulnfeed"
)

// The vulnerability feed watcher is the fetch-at-runtime layer that
// knowledge/README.md says a committed taxonomy pack cannot be. It keeps a
// local store of public vulnerability records and matches them against the
// fingerprints ARTEX already collected on targets.
//
// Nothing here creates a finding. A match is a candidate: the version-match
// rule in agent/worker.go and docs/external-surface-methodology.md both insist
// that a fingerprint resembling a CVE is a hypothesis until something proves
// the target is affected.
const (
	// vulnFeedTick is how often the watcher wakes. The feed jobs inside it run
	// on their own longer intervals recorded in vulnfeed_cursor.
	vulnFeedTick = 15 * time.Minute

	vulnFeedKEVEvery     = 6 * time.Hour    // CISA republishes KEV about daily
	vulnFeedCVEListEvery = 30 * time.Minute // cvelistV5 lands every ~10 minutes

	// vulnFeedCommitsPerTick bounds how many cvelistV5 commits one run expands.
	// Each commit needs a GitHub API call, and the anonymous quota is 60 per
	// hour, so a backlog is drained over several ticks rather than in one.
	vulnFeedCommitsPerTick = 8
	// vulnFeedRecordsPerTick bounds the CVE records one run fetches.
	vulnFeedRecordsPerTick = 100

	// vulnFeedAssetsPerTick bounds the fingerprint match scan. Most recently
	// seen assets come first, so an active engagement is matched sooner.
	vulnFeedAssetsPerTick = 50

	// NVD allows five requests per 30 seconds without an API key, so outbound
	// NVD queries are spaced and capped per tick.
	vulnFeedNVDPerTick = 20
	vulnFeedNVDSpacing = 7 * time.Second

	// vulnFeedNotifyPerTick bounds how many cve_published events one tick writes.
	// Delivery already caps fan-out and digest size, but writing thousands of rows
	// on the first run against the whole KEV catalogue is waste, and KEV is sorted
	// first so the cap spends itself on the highest signal.
	vulnFeedNotifyPerTick = 20

	feedCursorKEVLastRun     = "kev:last_run"
	feedCursorCVEListLastRun = "cvelist:last_run"
	feedCursorCVEListSHA     = "cvelist:sha"
)

// vulnFeedWatcher holds the watcher's dependencies. runVulnFeedWatch builds it
// from the Server; a zero value is inert rather than panicking.
type vulnFeedWatcher struct {
	pg     *db.DB
	client *vulnfeed.Client
}

// cpeTarget is one asset fingerprint CPE worth an outbound NVD query.
type cpeTarget struct {
	assetID int64
	cpe     string
}

// runVulnFeedWatch keeps the local vulnerability store current and matches it
// against stored fingerprints. It runs at startup so a restart does not wait a
// full interval, then on a ticker.
func (s *Server) runVulnFeedWatch(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	watcher := &vulnFeedWatcher{pg: s.m.pg, client: vulnfeed.NewClient()}
	watcher.runOnce(ctx)

	ticker := time.NewTicker(vulnFeedTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			watcher.runOnce(ctx)
		}
	}
}

// runOnce performs every job that is due. A failing job is logged and the rest
// still run: one unreachable feed must not stop the others.
func (w *vulnFeedWatcher) runOnce(ctx context.Context) {
	if w == nil || w.pg == nil {
		return
	}
	if w.due(ctx, feedCursorKEVLastRun, vulnFeedKEVEvery) {
		w.syncKEV(ctx)
	}
	if w.due(ctx, feedCursorCVEListLastRun, vulnFeedCVEListEvery) {
		w.syncCVEList(ctx)
	}
	w.matchFingerprints(ctx)
}

// due reports whether a job's interval has elapsed and, when it has, records
// this run's time. A job that has never run is due immediately.
func (w *vulnFeedWatcher) due(ctx context.Context, cursor string, every time.Duration) bool {
	store := w.pg.CVEAdvisories()
	last, err := store.GetVulnfeedCursor(ctx, cursor)
	if err != nil {
		slog.Warn("[vulnfeed] cursor read failed", "cursor", cursor, "err", err)
		return false
	}
	if last != "" {
		parsed, parseErr := time.Parse(time.RFC3339, last)
		if parseErr == nil && time.Since(parsed) < every {
			return false
		}
	}
	if err := store.SetVulnfeedCursor(ctx, cursor, time.Now().UTC().Format(time.RFC3339)); err != nil {
		slog.Warn("[vulnfeed] cursor write failed", "cursor", cursor, "err", err)
	}
	return true
}

// syncKEV refreshes the CISA Known Exploited Vulnerabilities catalogue. KEV is
// the highest signal feed available: it lists only vulnerabilities with known
// exploitation, and it names vendor and product directly.
func (w *vulnFeedWatcher) syncKEV(ctx context.Context) {
	result, err := w.client.FetchKEV(ctx)
	if err != nil {
		slog.Warn("[vulnfeed] KEV fetch failed", "err", err)
		return
	}
	stored, fresh, err := w.pg.CVEAdvisories().UpsertAdvisories(ctx, result.Advisories)
	if err != nil {
		slog.Warn("[vulnfeed] KEV store failed", "err", err)
		return
	}
	ids := make([]string, 0, len(result.Advisories))
	for _, advisory := range result.Advisories {
		ids = append(ids, advisory.CVEID)
	}
	if _, err := w.pg.CVEAdvisories().SyncKEVPresence(ctx, ids); err != nil {
		slog.Warn("[vulnfeed] KEV presence sync failed", "err", err)
	}
	w.notifyPublished(ctx, result.Advisories, fresh)
	slog.Info("[vulnfeed] KEV catalogue synced",
		"catalog_version", result.CatalogVersion, "records", len(ids), "stored", stored, "new", len(fresh))
}

// syncCVEList fetches CVE records added or modified in cvelistV5 since the last
// run. The stored SHA cursor makes the poll a delta: commits at or before the
// cursor are already handled.
func (w *vulnFeedWatcher) syncCVEList(ctx context.Context) {
	store := w.pg.CVEAdvisories()
	cursor, err := store.GetVulnfeedCursor(ctx, feedCursorCVEListSHA)
	if err != nil {
		slog.Warn("[vulnfeed] cvelist cursor read failed", "err", err)
		return
	}
	commits, err := w.client.RecentCVEListCommits(ctx, vulnFeedCommitsPerTick*2, cursor)
	if err != nil {
		slog.Warn("[vulnfeed] cvelist commit list failed", "err", err)
		return
	}
	if len(commits) == 0 {
		return
	}

	// commits arrive newest first; walk oldest first so the cursor advances
	// through history in order and a partially drained backlog resumes cleanly.
	var (
		fetched []vulnfeed.Advisory
		newest  string
		records int
	)
	for i := len(commits) - 1; i >= 0; i-- {
		commit := commits[i]
		for _, repoPath := range commit.Records {
			if records >= vulnFeedRecordsPerTick {
				break
			}
			if !vulnfeed.CVEListPath(repoPath) {
				continue
			}
			records++
			advisory, ok, err := w.client.FetchCVEListRecord(ctx, commit.SHA, repoPath)
			if err != nil {
				slog.Debug("[vulnfeed] cvelist record fetch failed", "path", repoPath, "err", err)
				continue
			}
			if !ok {
				continue
			}
			fetched = append(fetched, advisory)
		}
		if newest == "" {
			newest = commit.SHA
		}
	}
	if newest == "" {
		return
	}
	stored, fresh, err := store.UpsertAdvisories(ctx, fetched)
	if err != nil {
		slog.Warn("[vulnfeed] cvelist store failed", "err", err)
		return
	}
	if err := store.SetVulnfeedCursor(ctx, feedCursorCVEListSHA, newest); err != nil {
		slog.Warn("[vulnfeed] cvelist cursor write failed", "err", err)
	}
	w.notifyPublished(ctx, fetched, fresh)
	slog.Info("[vulnfeed] cvelistV5 delta synced",
		"commits", len(commits), "records_fetched", records, "stored", stored, "new", len(fresh))
}

// matchFingerprints matches stored advisories and live NVD queries against the
// fingerprints ARTEX has on its assets.
//
// The local match runs first and needs no outbound call. NVD is then queried
// for the fingerprints that carry a CPE, which is the query that covers the
// appliance and network-service space OSV does not reach.
func (w *vulnFeedWatcher) matchFingerprints(ctx context.Context) {
	store := w.pg.CVEAdvisories()
	assets, err := store.ListFingerprintAssets(ctx, vulnFeedAssetsPerTick)
	if err != nil {
		slog.Warn("[vulnfeed] fingerprint asset scan failed", "err", err)
		return
	}
	if len(assets) == 0 {
		return
	}

	// Names to match locally, and the CPEs worth an outbound NVD query.
	names := make(map[string]string, len(assets)*2) // normalised name -> match kind
	var cpeTargets []cpeTarget
	for _, asset := range assets {
		for _, tech := range asset.Technologies {
			if normalized := normalizeFeedName(tech); normalized != "" {
				names[normalized] = "technology"
			}
		}
		for _, port := range asset.OpenPorts {
			if product := feedString(port["product"]); product != "" {
				if normalized := normalizeFeedName(product); normalized != "" {
					names[normalized] = "keyword"
				}
			}
			if cpe := feedString(port["cpe"]); cpe != "" {
				cpeTargets = append(cpeTargets, cpeTarget{assetID: asset.ID, cpe: cpe})
			}
		}
	}

	nameList := make([]string, 0, len(names))
	for name := range names {
		nameList = append(nameList, name)
	}
	advisories, err := store.ListAdvisoriesForProducts(ctx, nameList, 500)
	if err != nil {
		slog.Warn("[vulnfeed] local advisory match failed", "err", err)
		return
	}

	var candidates []db.CVECandidate
	for _, asset := range assets {
		for _, advisory := range advisories {
			kind, matched := matchAdvisoryToAsset(names, advisory)
			if !matched {
				continue
			}
			candidates = append(candidates, db.CVECandidate{
				AssetID:   asset.ID,
				CVEID:     advisory.CVEID,
				Source:    advisory.Source,
				MatchKind: kind,
				MatchedOn: strings.TrimSpace(advisory.Vendor + " " + advisory.Product),
			})
		}
	}
	if len(candidates) > 0 {
		stored, err := store.UpsertCandidates(ctx, candidates)
		if err != nil {
			slog.Warn("[vulnfeed] candidate store failed", "err", err)
		} else if stored > 0 {
			slog.Info("[vulnfeed] local fingerprint match stored candidates", "candidates", stored)
		}
	}

	w.queryNVDForCPEs(ctx, store, cpeTargets)
}

// queryNVDForCPEs asks NVD for every vulnerability matching a fingerprint CPE.
// Calls are spaced and capped because NVD allows five requests per 30 seconds
// without an API key.
func (w *vulnFeedWatcher) queryNVDForCPEs(ctx context.Context, store *db.CVEAdvisoryStore, targets []cpeTarget) {
	if len(targets) == 0 {
		return
	}
	seen := map[string]bool{}
	queried := 0
	for _, target := range targets {
		if queried >= vulnFeedNVDPerTick {
			return
		}
		if seen[target.cpe] {
			continue
		}
		seen[target.cpe] = true
		queried++

		advisories, err := w.client.SearchNVDByCPE(ctx, target.cpe)
		if err != nil {
			slog.Debug("[vulnfeed] NVD CPE query failed", "cpe", target.cpe, "err", err)
			continue
		}
		if len(advisories) == 0 {
			continue
		}
		// No cve_published event here: an NVD CPE hit is a product match against
		// an existing record, not a newly published CVE, and this is the noisiest
		// source of all.
		if _, _, err := store.UpsertAdvisories(ctx, advisories); err != nil {
			slog.Warn("[vulnfeed] NVD advisory store failed", "err", err)
			continue
		}
		candidates := make([]db.CVECandidate, 0, len(advisories))
		for _, advisory := range advisories {
			candidates = append(candidates, db.CVECandidate{
				AssetID:   target.assetID,
				CVEID:     advisory.CVEID,
				Source:    string(vulnfeed.SourceNVD),
				MatchKind: "cpe",
				MatchedOn: target.cpe,
			})
		}
		if _, err := store.UpsertCandidates(ctx, candidates); err != nil {
			slog.Warn("[vulnfeed] NVD candidate store failed", "err", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(vulnFeedNVDSpacing):
		}
	}
}

// matchAdvisoryToAsset reports whether an advisory names something this asset
// exposes, and which kind of match produced it.
func matchAdvisoryToAsset(names map[string]string, advisory db.CVEAdvisory) (kind string, matched bool) {
	for _, candidate := range []string{advisory.Vendor, advisory.Product} {
		normalized := normalizeFeedName(candidate)
		if normalized == "" {
			continue
		}
		if from, ok := names[normalized]; ok {
			return from, true
		}
	}
	return "", false
}

// normalizeFeedName lowercases and trims a product or technology name so a
// feed's "Apache" and a scanner's "apache" match.
func normalizeFeedName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// feedString reads a value out of a jsonb object decoded into map[string]any.
func feedString(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	default:
		return ""
	}
}

// notifyPublished writes a cve_published event for each advisory this run had not
// stored before. It is a feed notice, not a finding: FindingID and TaskID stay 0,
// and Severity comes from the advisory's own CVSS so an operator's min_severity
// filter still applies to it.
//
// Only the publication feeds call this. An NVD CPE hit is a product match against
// a record that may be years old, and notifying on that would turn the channel
// into a per-asset vulnerability log.
func (w *vulnFeedWatcher) notifyPublished(ctx context.Context, advisories []vulnfeed.Advisory, fresh []string) {
	if w == nil || w.pg == nil || len(fresh) == 0 {
		return
	}
	freshSet := make(map[string]bool, len(fresh))
	for _, id := range fresh {
		freshSet[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	// KEV first: it is the only feed that asserts known exploitation, so the
	// per-tick cap spends itself on the records an operator acts on.
	ordered := make([]vulnfeed.Advisory, len(advisories))
	copy(ordered, advisories)
	slices.SortStableFunc(ordered, func(a, b vulnfeed.Advisory) int {
		if a.InKEV == b.InKEV {
			return 0
		}
		if b.InKEV {
			return 1
		}
		return -1
	})
	written := 0
	for _, advisory := range ordered {
		if written >= vulnFeedNotifyPerTick {
			break
		}
		id := strings.ToUpper(strings.TrimSpace(advisory.CVEID))
		if id == "" || !freshSet[id] {
			continue
		}
		written++
		snap := notify.Snapshot{
			Kind:      notify.EventCVDPublished,
			FindingID: 0,
			VulnClass: advisoryVulnClass(advisory),
			Name:      id,
			Severity:  advisorySeverity(advisory),
			Summary:   advisorySummary(advisory),
		}
		if _, err := w.pg.AddNotificationEvent(ctx, notify.EventCVDPublished, 0, snap); err != nil {
			slog.Warn("[vulnfeed] cve_published event write failed", "cve", id, "err", err)
		}
	}
	if written > 0 {
		slog.Info("[vulnfeed] published events queued", "events", written, "new", len(fresh))
	}
}

// advisoryVulnClass names the advisory for the channel's vuln-class filter and for
// the item title. cvelistV5 CNAs frequently write the literal vendor "n/a", which
// is a placeholder rather than a name and must not become one.
func advisoryVulnClass(advisory vulnfeed.Advisory) string {
	vendor, product := feedVendor(advisory.Vendor), feedProduct(advisory.Product)
	switch {
	case vendor != "" && product != "" && !strings.EqualFold(vendor, product):
		return vendor + "/" + product
	case product != "":
		return product
	case vendor != "":
		return vendor
	default:
		return "cve"
	}
}

// feedVendor and feedProduct trim a feed's placeholder values away.
func feedVendor(vendor string) string {
	vendor = strings.TrimSpace(vendor)
	if strings.EqualFold(vendor, "n/a") || vendor == "-" {
		return ""
	}
	return vendor
}

func feedProduct(product string) string {
	product = strings.TrimSpace(product)
	if strings.EqualFold(product, "n/a") || product == "-" {
		return ""
	}
	return product
}

// advisorySeverity maps the advisory's own CVSS onto the notify ladder. A KEV entry
// is at least high, because the catalogue asserts known exploitation, which a score
// alone does not capture; a KEV entry flagged for ransomware use is critical. An
// advisory with no score is info rather than unknown: an unknown severity is
// dropped by every channel that sets min_severity, and a silently dropped notice is
// worse than a quiet one.
func advisorySeverity(advisory vulnfeed.Advisory) string {
	switch {
	case advisory.InKEV && advisory.KEVRansomware:
		return "critical"
	case advisory.InKEV:
		return "high"
	case !advisory.HasCVSS:
		return "info"
	case advisory.CVSS >= 9:
		return "critical"
	case advisory.CVSS >= 7:
		return "high"
	case advisory.CVSS >= 4:
		return "medium"
	default:
		return "low"
	}
}

// advisorySummary is the advisory's own summary plus the facts an operator acts on.
func advisorySummary(advisory vulnfeed.Advisory) string {
	summary := strings.TrimSpace(advisory.Summary)
	var notes []string
	if advisory.InKEV {
		if advisory.KEVDateAdded != "" {
			notes = append(notes, "added to CISA KEV on "+advisory.KEVDateAdded)
		} else {
			notes = append(notes, "listed in CISA KEV")
		}
	}
	if advisory.KEVRansomware {
		notes = append(notes, "known ransomware campaign use")
	}
	if advisory.HasCVSS {
		notes = append(notes, fmt.Sprintf("CVSS %.1f", advisory.CVSS))
	}
	if len(notes) == 0 {
		return summary
	}
	joined := strings.Join(notes, "; ")
	if summary == "" {
		return joined
	}
	return summary + " (" + joined + ")"
}
