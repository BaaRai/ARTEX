// intel.go — read-only intel panel aggregation (GET /api/intel/overview).
//
// One request assembles the whole System Intel page from sources that already
// exist; nothing here writes:
//   - freshness: the hints pack + KEV snapshot via loadFreshnessDoc, the
//     embedded knowledge pack via knowledge.Default();
//   - deployment: the gate/approval audit trail (audit_logs/*.jsonl + latest.json);
//   - fingerprints: per-task target_fingerprint facts (FactsBySubtype);
//   - ATT&CK mapping: how many findings carry a CWE the embedded pack knows.
//
// Shape mirrors target_gate_posture.go: s.pg(w) guard, one bounded query
// context, PG errors go to the log, the client gets a generic 503. The
// file-backed parts (freshness, audit trail) degrade to "missing" instead of
// failing the whole endpoint — they are deployment artifacts, not the DB.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
)

const intelQueryTimeout = 5 * time.Second

// intelMaxAuditRecords caps each jsonl trail so a huge gate history cannot
// balloon the response; the newest records are kept.
const intelMaxAuditRecords = 50

// intelFingerprintWarningLimit caps the per-task warning list (fingerprints
// usually carry one or two).
const intelFingerprintWarningLimit = 5

// intelMaxStageHistory caps the stage trail the panel receives.
const intelMaxStageHistory = 40

type intelSourceInfo struct {
	Source      string `json:"source"`
	Title       string `json:"title"`
	License     string `json:"license"`
	LicenseURL  string `json:"license_url,omitempty"`
	SourceURL   string `json:"source_url,omitempty"`
	RetrievedAt string `json:"retrieved_at"`
	Entries     int    `json:"entries"`
}

// intelHint mirrors one entry of the hints pack (subset of FreshnessDoc's
// anonymous hint struct, kept for a stable JSON shape).
type intelHint struct {
	CVEID          string `json:"cve_id"`
	VendorProduct  string `json:"vendor_product"`
	Name           string `json:"name"`
	DateAdded      string `json:"date_added"`
	RequiredAction string `json:"required_action"`
	Target         string `json:"target"`
}

type intelFreshness struct {
	// Available is false when no hints pack exists on this deployment.
	Available      bool              `json:"available"`
	GeneratedAt    string            `json:"generated_at"`
	PackAgeDays    int               `json:"pack_age_days"`
	MaxPackAgeDays int               `json:"max_pack_age_days"`
	Stale          bool              `json:"stale"`
	KEV            intelDocKEV       `json:"kev"`
	AttackPack     intelDocAttack    `json:"attack_pack"`
	Hints          []intelHint       `json:"hints"`
	Sources        []intelSourceInfo `json:"sources"`
	PackStale      bool              `json:"pack_stale"`
}

type intelDocKEV struct {
	CatalogVersion string `json:"catalog_version"`
	DateReleased   string `json:"date_released"`
	Count          int    `json:"count"`
}

type intelDocAttack struct {
	GeneratedAt string `json:"generated_at"`
	Entries     int    `json:"entries"`
}

// intelDeployState mirrors audit_logs/deploy_state.json (SKILL.md §七.1).
// Available is false when the file is absent — §十.1 treats an unverifiable
// state as BLOCKED, so the panel must be able to show "no record" distinctly.
type intelDeployState struct {
	// Available is false when the file is missing (never on a parse error —
	// that is a reported problem, not an absent record).
	Available bool   `json:"available"`
	RunID     string `json:"run_id,omitempty"`
	// CurrentStage is one of the eleven stages in scripts/deploy_state.py's
	// TRANSITIONS table; "" means the record could not be read.
	CurrentStage        string                    `json:"current_stage"`
	UpdatedAT           string                    `json:"updated_at,omitempty"`
	StageStartedAT      string                    `json:"stage_started_at,omitempty"`
	SourceCommit        string                    `json:"source_commit,omitempty"`
	ReportSHA256        string                    `json:"report_sha256,omitempty"`
	TargetImageDigest   string                    `json:"target_image_digest,omitempty"`
	PreviousImageDigest string                    `json:"previous_image_digest,omitempty"`
	ApprovalID          string                    `json:"approval_id,omitempty"`
	RollbackStatus      string                    `json:"rollback_status,omitempty"`
	Note                string                    `json:"note,omitempty"`
	Unsettled           bool                      `json:"unsettled"`
	HealthChecks        map[string]intelHealthRow `json:"health_checks"`
	StageHistory        []intelStageRecord        `json:"stage_history"`
	Problems            []string                  `json:"problems"`
}

type intelHealthRow struct {
	Status string `json:"status"`
	At     string `json:"at,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type intelStageRecord struct {
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	At   string `json:"at,omitempty"`
}

// intelDeployment is the gate/approval audit trail plus the build identity.
type intelDeployment struct {
	Version       string            `json:"version"`
	Commit        string            `json:"commit,omitempty"`
	GoVersion     string            `json:"go_version,omitempty"`
	BuildTime     string            `json:"build_time,omitempty"`
	GateEvents    []json.RawMessage `json:"gate_events"`
	Approvals     []json.RawMessage `json:"approvals"`
	Latest        json.RawMessage   `json:"latest"`
	DeployState   intelDeployState  `json:"deploy_state"`
	StateFile     string            `json:"state_file"`
	EventsFile    string            `json:"events_file"`
	ApprovalsFile string            `json:"approvals_file"`
	LatestFile    string            `json:"latest_file"`
}

// intelFingerprint is one task's latest target fingerprint fact.
type intelFingerprint struct {
	TaskID        string          `json:"task_id"`
	FactID        int64           `json:"fact_id"`
	CreatedAt     string          `json:"created_at"`
	URL           string          `json:"url"`
	FinalURL      string          `json:"final_url"`
	Status        int             `json:"status"`
	ContentType   string          `json:"content_type"`
	Title         string          `json:"title"`
	Server        string          `json:"server"`
	CanonicalHost string          `json:"canonical_host"`
	ProbePaths    map[string]int  `json:"probe_paths"`
	ProbeExists   map[string]bool `json:"probe_exists"`
	Warnings      []string        `json:"warnings"`
}

// intelFingerprintFact is the payload shape stored by FingerprintTarget.
type intelFingerprintFact struct {
	Fingerprint struct {
		URL           string          `json:"url"`
		FinalURL      string          `json:"final_url"`
		Status        int             `json:"status"`
		ContentType   string          `json:"content_type"`
		Title         string          `json:"title"`
		Server        string          `json:"server"`
		CanonicalHost string          `json:"canonical_host"`
		ProbePaths    map[string]int  `json:"probe_paths"`
		ProbeExists   map[string]bool `json:"probe_exists"`
		Warnings      []string        `json:"warnings"`
	} `json:"fingerprint"`
	Warnings []string `json:"warnings"`
}

type intelFingerprintTask struct {
	TaskID string             `json:"task_id"`
	Facts  []intelFingerprint `json:"facts"`
}

// intelCWEMapping counts finding→CWE coverage over the embedded pack.
type intelCWEMapping struct {
	FindingsTotal       int            `json:"findings_total"`
	FindingsMapped      int            `json:"findings_mapped"`
	UnmappedVulnclasses []string       `json:"unmapped_vulnclasses"`
	MappedCWEs          map[string]int `json:"mapped_cwes"`
}

type intelOverview struct {
	Freshness    intelFreshness         `json:"freshness"`
	Deployment   intelDeployment        `json:"deployment"`
	Fingerprints []intelFingerprintTask `json:"fingerprints"`
	CWE          intelCWEMapping        `json:"cwe_mapping"`
}

// intelOverview assembles the whole panel in one response.
func (s *Server) intelOverview(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), intelQueryTimeout)
	defer cancel()

	out := intelOverview{
		Freshness:    s.intelFreshness(),
		Deployment:   s.intelDeployment(),
		Fingerprints: s.intelFingerprints(ctx),
		CWE:          s.intelCWEMapping(ctx),
	}
	writeJSON(w, http.StatusOK, out)
}

// intelFreshness reads the hints pack + embedded knowledge pack. A missing or
// unparseable pack degrades to available=false, never a 503.
func (s *Server) intelFreshness() intelFreshness {
	out := intelFreshness{
		MaxPackAgeDays: int(maxFreshnessPackAge.Hours() / 24),
		Hints:          []intelHint{},
		Sources:        []intelSourceInfo{},
	}

	dir := ""
	if s.m != nil {
		dir = s.m.dir
	}
	if doc, err := loadFreshnessDoc(dir); err == nil {
		out.Available = true
		out.GeneratedAt = doc.GeneratedAt
		out.PackAgeDays = packAgeDays(doc.GeneratedAt)
		out.Stale = time.Duration(out.PackAgeDays)*24*time.Hour > maxFreshnessPackAge
		out.KEV = intelDocKEV{CatalogVersion: doc.KEV.CatalogVersion, DateReleased: doc.KEV.DateReleased, Count: doc.KEV.Count}
		out.AttackPack = intelDocAttack{GeneratedAt: doc.AttackPack.GeneratedAt, Entries: doc.AttackPack.Entries}
		for _, h := range doc.Hints {
			out.Hints = append(out.Hints, intelHint{
				CVEID: h.CVEID, VendorProduct: h.VendorProduct, Name: h.Name,
				DateAdded: h.DateAdded, RequiredAction: h.RequiredAction, Target: h.Target,
			})
		}
	} else {
		log.Printf("[intel] no hints pack (%v) — freshness section reports unavailable", err)
	}

	if pack, err := knowledge.Default(); err == nil {
		for _, name := range pack.SourceNames() {
			if info, ok := pack.SourceInfo(name); ok {
				out.Sources = append(out.Sources, intelSourceInfo{
					Source: info.Source, Title: info.Title, License: info.License,
					LicenseURL: info.LicenseURL, SourceURL: info.SourceURL,
					RetrievedAt: info.RetrievedAt, Entries: info.Entries,
				})
			}
		}
	} else {
		log.Printf("[intel] embedded knowledge pack: %v", err)
	}
	return out
}

// intelAuditTrailDir resolves the audit_logs directory: the deployment data
// dir first (the compose mount), then the repo working dir so local runs and
// tests find it — same rule as loadFreshnessDoc.
func (s *Server) intelAuditTrailDir() string {
	var candidates []string
	if s.m != nil && s.m.dir != "" {
		candidates = append(candidates, filepath.Join(s.m.dir, "audit_logs"))
	}
	candidates = append(candidates, "audit_logs")
	for _, c := range candidates {
		if st, err := os.Stat(filepath.Join(c, "gate_events.jsonl")); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// intelReadTailJSONL reads the last n lines of a jsonl file (whole file
// buffered; the trail is small and append-only).
func intelReadTailJSONL(path string, n int) ([]json.RawMessage, string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, ""
	}
	lines := strings.Split(string(raw), "\n")
	var out []json.RawMessage
	seen := 0
	for i := len(lines) - 1; i >= 0 && seen < n; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if !json.Valid([]byte(line)) {
			continue
		}
		out = append([]json.RawMessage{json.RawMessage(line)}, out...)
		seen++
	}
	return out, path
}

// intelDeployment gathers the gate/approval trail, the persisted deployment
// state and the build identity.
func (s *Server) intelDeployment() intelDeployment {
	out := intelDeployment{
		Version:     BuildVersion,
		GateEvents:  []json.RawMessage{},
		Approvals:   []json.RawMessage{},
		DeployState: intelDeployState{HealthChecks: map[string]intelHealthRow{}, StageHistory: []intelStageRecord{}, Problems: []string{}},
	}
	if bi := currentBuildInfo(BuildVersion, BuildCommit); bi != (buildInfo{}) {
		out.Commit = bi.Commit
		out.GoVersion = bi.GoVersion
		out.BuildTime = bi.BuildTime
	}
	if dir := s.intelAuditTrailDir(); dir != "" {
		out.StateFile = filepath.Join(dir, "deploy_state.json")
		events, eventsPath := intelReadTailJSONL(filepath.Join(dir, "gate_events.jsonl"), intelMaxAuditRecords)
		if events != nil {
			out.GateEvents = events
			out.EventsFile = eventsPath
		}
		approvals, approvalsPath := intelReadTailJSONL(filepath.Join(dir, "approvals.jsonl"), intelMaxAuditRecords)
		if approvals != nil {
			out.Approvals = approvals
			out.ApprovalsFile = approvalsPath
		}
		latestPath := filepath.Join(dir, "latest.json")
		if raw, err := os.ReadFile(latestPath); err == nil && json.Valid(raw) {
			out.Latest = json.RawMessage(raw)
			out.LatestFile = latestPath
		}
		out.DeployState = s.intelDeployState(dir)
	} else {
		log.Printf("[intel] no audit_logs directory found — deployment section reports no trail")
	}
	return out
}

// intelDeployState reads audit_logs/deploy_state.json — the record SKILL.md §七
// says a deployment is judged by. An absent file is not an error (available=
// false); an unreadable one is, and is reported through Problems rather than
// thrown, because the rest of the deployment section still has value.
func (s *Server) intelDeployState(dir string) intelDeployState {
	out := intelDeployState{
		HealthChecks: map[string]intelHealthRow{},
		StageHistory: []intelStageRecord{},
		Problems:     []string{},
	}
	path := filepath.Join(dir, "deploy_state.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		// §二.4/§十.1: no record at all is not a failure of this endpoint, but
		// the panel must be able to say so instead of showing a blank stage.
		out.Available = false
		out.Problems = append(out.Problems, "no deploy_state.json yet — run scripts/pre_deploy_gate.sh to start one")
		return out
	}
	if !json.Valid(raw) {
		out.Problems = append(out.Problems, "deploy_state.json unreadable — run scripts/deploy_state.py recover")
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		// A record whose shape changed (a new stage field, a renamed key) is
		// still worth showing; only the parts that parsed are reported.
		out.Problems = append(out.Problems, fmt.Sprintf("deploy_state.json partially readable: %v", err))
		return out
	}
	out.Available = true
	if out.CurrentStage == "" {
		out.Problems = append(out.Problems, "deploy_state.json has no current_stage")
	}
	out.Unsettled = intelUnsettledStages[out.CurrentStage]
	out.HealthChecks = intelOrEmpty(out.HealthChecks)
	out.StageHistory = intelOrEmptySlice(out.StageHistory)
	// Bound the trail server-side too: the file caps at 40, but a hand-edited
	// or older record must not be able to grow the response.
	if len(out.StageHistory) > intelMaxStageHistory {
		out.StageHistory = out.StageHistory[len(out.StageHistory)-intelMaxStageHistory:]
		out.Problems = append(out.Problems, "stage_history truncated to the newest records")
	}
	if out.TargetImageDigest == "" && out.CurrentStage == "deploying" {
		out.Problems = append(out.Problems, "deploying without a target image digest")
	}
	if out.RollbackStatus == "rollback_failed" && out.PreviousImageDigest == "" {
		out.Problems = append(out.Problems, "rollback_failed without a previous image digest")
	}
	return out
}

// intelUnsettledStages mirrors UNSETTLED_STAGES in scripts/deploy_state.py: a
// stage that has not reached a verdict, so a restart must block on it (§十.1).
var intelUnsettledStages = map[string]bool{
	"checking": true, "downloading": true, "verifying_sha256": true,
	"auditing": true, "awaiting_approval": true, "deploying": true,
}

func intelOrEmpty(m map[string]intelHealthRow) map[string]intelHealthRow {
	if m == nil {
		return map[string]intelHealthRow{}
	}
	return m
}

func intelOrEmptySlice(s []intelStageRecord) []intelStageRecord {
	if s == nil {
		return []intelStageRecord{}
	}
	return s
}

// intelFingerprints reads each live task's target_fingerprint facts, newest
// first per task. Tasks without a fact are omitted; a store error degrades
// that task to an empty list rather than failing the endpoint.
func (s *Server) intelFingerprints(ctx context.Context) []intelFingerprintTask {
	out := []intelFingerprintTask{}
	if s.m == nil {
		return out
	}
	for _, task := range s.m.List() {
		if task.Store == nil || task.ExpID == 0 {
			continue
		}
		nodes, err := task.Store.FactsBySubtypeContext(ctx, db.FactSubtypeTargetFingerprint)
		if err != nil {
			log.Printf("[intel] fingerprints for task %s: %v", task.ID, err)
			continue
		}
		if len(nodes) == 0 {
			continue
		}
		facts := make([]intelFingerprint, 0, len(nodes))
		for _, n := range nodes {
			var fact intelFingerprintFact
			if err := json.Unmarshal(n.Payload, &fact); err != nil {
				log.Printf("[intel] fingerprint fact %d on task %s unparseable: %v", n.ID, task.ID, err)
				continue
			}
			facts = append(facts, intelFingerprint{
				TaskID: task.ID, FactID: n.ID, CreatedAt: n.CreatedAt.UTC().Format(time.RFC3339),
				URL: fact.Fingerprint.URL, FinalURL: fact.Fingerprint.FinalURL,
				Status: fact.Fingerprint.Status, ContentType: fact.Fingerprint.ContentType,
				Title: fact.Fingerprint.Title, Server: fact.Fingerprint.Server,
				CanonicalHost: fact.Fingerprint.CanonicalHost,
				ProbePaths:    fact.Fingerprint.ProbePaths, ProbeExists: fact.Fingerprint.ProbeExists,
				Warnings: fact.Warnings,
			})
			if len(facts) >= 1 { // newest fact per task is the panel's need
				break
			}
		}
		if len(facts) > 0 {
			out = append(out, intelFingerprintTask{TaskID: task.ID, Facts: facts})
		}
	}
	return out
}

// intelCWEMapping measures how many findings carry a CWE the embedded catalog
// can canonicalize (ATT&CK/CWE mapping coverage). A finding the reporter cited
// a CWE id for counts through that id; the rest fall back to their vuln class,
// which is a description and only canonicalizes when it happens to be an id.
func (s *Server) intelCWEMapping(ctx context.Context) intelCWEMapping {
	out := intelCWEMapping{
		UnmappedVulnclasses: []string{},
		MappedCWEs:          map[string]int{},
	}
	pg := s.m.PG()
	if pg == nil {
		return out
	}
	findings, err := pg.ListFindings(5000)
	if err != nil {
		log.Printf("[intel] cwe mapping findings query: %v", err)
		return out
	}
	unmapped := map[string]bool{}
	for _, f := range findings {
		out.FindingsTotal++
		cwe := knowledge.CanonicalCWE(f.CWE)
		if cwe == "" {
			cwe = knowledge.CanonicalCWE(f.VulnClass)
		}
		if cwe != "" {
			out.FindingsMapped++
			out.MappedCWEs[cwe]++
		} else if f.VulnClass != "" {
			unmapped[f.VulnClass] = true
		}
	}
	for class := range unmapped {
		out.UnmappedVulnclasses = append(out.UnmappedVulnclasses, class)
	}
	// Stable order for the client's list rendering.
	sort.Strings(out.UnmappedVulnclasses)
	return out
}
