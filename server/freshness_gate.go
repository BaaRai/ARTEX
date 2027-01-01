// freshness_gate.go — pre-task CVE/ATT&CK freshness gate.
//
// Before a task's goals are decomposed, the runtime injects the freshest
// intel pack (scripts/kev_sync_stub.py output: target_cve_hints.json) and the
// current knowledge-pack manifest (knowledge/data/sources.json) as guidance,
// mirroring how ssrfVerificationGuidance feeds the decomposition prompt.
//
// Gate rules (stage 3 of the freshness-gate skill):
//   - the pack must be at most MAX_PACK_AGE days old, else the hints are
//     dropped (STALE — logged, worker guidance degrades gracefully);
//   - the hints file is read from s.m.dir (the deployment data dir) with a
//     repo-relative fallback;
//   - everything is advisory text: a missing/stale pack never blocks the task.
package server

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Max pack age before hints are considered stale.
//
// This is the DERIVED hints pack (scripts/target_cve_hints.json), which is
// rebuilt from the KEV snapshot, so it carries the KEV budget: CISA republishes
// KEV daily, hence 14 days. scripts/pre_deploy_gate.sh uses the same number for
// KEV (MAX_KEV_AGE=14) — keep the two in step or the panel and the gate would
// disagree about what counts as fresh. The knowledge pack
// (knowledge/data/sources.json, refreshed quarterly) has its own, looser 45d
// budget in the gate; it is a different artifact and is not governed here.
const maxFreshnessPackAge = 14 * 24 * time.Hour

// FreshnessDoc mirrors scripts/target_cve_hints.json.
type FreshnessDoc struct {
	GeneratedAt string `json:"generated_at"`
	KEV         struct {
		CatalogVersion string `json:"catalogVersion"`
		DateReleased   string `json:"dateReleased"`
		Count          int    `json:"count"`
	} `json:"kev"`
	AttackPack struct {
		GeneratedAt string `json:"generated_at"`
		Entries     int    `json:"entries"`
	} `json:"attack_pack"`
	Hints []struct {
		CVEID          string `json:"cveID"`
		VendorProduct  string `json:"vendorProduct"`
		Name           string `json:"name"`
		DateAdded      string `json:"dateAdded"`
		RequiredAction string `json:"requiredAction"`
		Target         string `json:"target"`
	} `json:"hints"`
}

// loadFreshnessDoc reads the hints file: explicit data dir first, then the
// repo working dir (so `go test` and local runs work).
func loadFreshnessDoc(dir string) (*FreshnessDoc, error) {
	var candidates []string
	if dir != "" {
		candidates = append(candidates,
			filepath.Join(dir, "scripts", "target_cve_hints.json"),
			filepath.Join(dir, "target_cve_hints.json"))
	}
	// Repo-relative fallback so `go test` and local runs work even when no
	// data dir is configured.
	candidates = append(candidates, "scripts/target_cve_hints.json")
	for _, c := range candidates {
		raw, err := os.ReadFile(c)
		if err != nil {
			continue
		}
		var doc FreshnessDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse %s: %w", c, err)
		}
		return &doc, nil
	}
	return nil, os.ErrNotExist
}

// packAgeDays returns whole days since GeneratedAt (date-only), 0 when unset.
func packAgeDays(generatedAt string) int {
	for _, layout := range []string{"2006-01-02", time.RFC3339} {
		if ts, err := time.Parse(layout, generatedAt); err == nil {
			return int(time.Since(ts).Hours() / 24)
		}
	}
	return 0
}

// freshnessGuidance builds the goal-decomposition guidance block for the task.
// Empty string = nothing to inject (no pack, no hints, or stale pack).
func (s *Server) freshnessGuidance(t *Task) string {
	// Prefer the data dir when present; unit tests exercise the
	// cwd-relative fallback by pointing s.m.dir at their temp dir.
	dir := ""
	if s.m != nil {
		dir = s.m.dir
	}
	doc, err := loadFreshnessDoc(dir)
	if err != nil {
		// Missing pack is normal before the first kev_sync run: log once per
		// task, degrade to no guidance.
		log.Printf("[freshness] task %s: no hints pack (%v) — gate passes silently", t.ID, err)
		return ""
	}
	age := packAgeDays(doc.GeneratedAt)
	if age > int(maxFreshnessPackAge.Hours()/24) {
		log.Printf("[freshness] task %s: hints pack STALE (%s, %dd old > %dd) — dropping hints",
			t.ID, doc.GeneratedAt, age, int(maxFreshnessPackAge.Hours()/24))
		return ""
	}
	if len(doc.Hints) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n**Freshness intel (CVE/ATT&CK pre-check)**: the CISA KEV catalog ")
	fmt.Fprintf(&b, "%s (released %s, %d entries) and the MITRE ATT&CK knowledge pack ",
		doc.KEV.CatalogVersion, doc.KEV.DateReleased, doc.KEV.Count)
	fmt.Fprintf(&b, "(%d techniques, generated %s, %d days old) were synced before this ",
		doc.AttackPack.Entries, doc.AttackPack.GeneratedAt, age)
	b.WriteString("task started. Ranked KEV CVEs relevant to this deployment follow. " +
		"Fold them into the plan as verification targets (test the CVE where the product " +
		"surface exists; cite the technique ids where evidence supports them). " +
		"They are leads, not findings: confirm against the live target before recording.\n")
	limit := len(doc.Hints)
	if limit > 12 {
		limit = 12 // single-asset cap per the skill spec
	}
	for _, h := range doc.Hints[:limit] {
		fmt.Fprintf(&b, "- %s | %s | added %s | action: %s\n",
			h.CVEID, h.VendorProduct, h.DateAdded, h.RequiredAction)
	}
	return b.String()
}
