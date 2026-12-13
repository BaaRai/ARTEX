package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/evidence"
)

// Manual garbage collection (POST /api/gc).
//
// The gc handler used to be a stub returning {"removed":0} while the real
// sweeps ran only on background timers. This handler triggers those same
// safe sweeps on demand and reports what they removed:
//
//   - evidence: evidence.Store.CollectCounted, the counted form of the
//     hourly Collect pass. It deletes only snapshots with no finding
//     binding that have stayed unreferenced past a 24h grace, and unlinks
//     only blob files no remaining snapshot references past the same
//     grace. Live/bound evidence is never touched.
//   - traffic: the operator-configured retention window
//     (traffic_retention_days, default 0 = keep forever), applied with the
//     same cutoff logic as the Settings "Prune now" handler and the hourly
//     sweepTrafficRetention loop. With retention off this component is a
//     no-op — GC never invents its own TTL. Bound finding evidence is
//     unaffected (bodies were copied into the evidence store at bind time).
//   - archive: always 0. archivestore.Store has no enumeration or orphan
//     sweep — Delete requires the exact URI of a known archive row, and
//     listing the bucket to guess at orphans could delete a live cold
//     archive. There is no safe collector to wire, so the component is
//     reported honestly as zero rather than faked.
//
// The legacy frontend call sends ?ttl=86400; the query parameter is ignored
// for the reason above (no store has a safe TTL-based entry point) and kept
// only for wire compatibility. The request body is optional: an empty body
// and {} are both accepted, as is {"dry_run": bool}.
//
// dry_run: none of the underlying mechanisms offers a count-only mode
// (evidence collection mutates as it counts; traffic deletion is a single
// locked operation), so a dry run short-circuits every collector instead
// of fabricating an estimate or deleting. It returns removed=0 with
// dry_run=true to state plainly that nothing ran.
//
// Error policy: GC is a best-effort multi-component sweep, so a partial
// failure still returns 200 with per-component counts, an "errors" list,
// and a log line per failed component — the operator can see what ran and
// retry. Only when every attempted collector failed does the handler
// return 500, carrying the codebase's usual {"error": ...} shape (see
// writeErr/pruneTrafficRetention) alongside the same detail fields.
const (
	gcTimeout           = 5 * time.Minute
	maxGCRequestBytes   = 16 << 10
	gcComponentEvidence = "evidence"
	gcComponentTraffic  = "traffic"
)

// gcCollector is one GC component: run it and report how many storage
// objects (rows/files) it removed.
type gcCollector struct {
	name string
	run  func(ctx context.Context) (int64, error)
}

type gcOutcome struct {
	name    string
	removed int64
	err     error
}

// gcReport is the aggregated result of one executeGC run.
type gcReport struct {
	removed   int64
	dryRun    bool
	attempted int
	outcomes  []gcOutcome
	errs      []string
}

// removedFor returns the count reported by one component, or 0 when that
// component did not run (absent store, or a dry run).
func (r gcReport) removedFor(name string) int64 {
	for _, o := range r.outcomes {
		if o.name == name {
			return o.removed
		}
	}
	return 0
}

// allFailed reports whether at least one collector was attempted and every
// attempted collector failed.
func (r gcReport) allFailed() bool {
	return r.attempted > 0 && len(r.errs) == r.attempted
}

// executeGC runs collectors in order against ctx, aggregating removed
// counts and collecting "component: error" strings. A collector that
// returns a count alongside an error (work committed before a later step
// failed, e.g. traffic's blob reclaim) still contributes its count.
// Negative counts are clamped to 0. In dry-run mode no collector is invoked.
func executeGC(ctx context.Context, dryRun bool, collectors []gcCollector) gcReport {
	report := gcReport{dryRun: dryRun}
	if dryRun {
		return report
	}
	report.attempted = len(collectors)
	for _, c := range collectors {
		n, err := c.run(ctx)
		if n < 0 {
			n = 0
		}
		report.outcomes = append(report.outcomes, gcOutcome{name: c.name, removed: n, err: err})
		report.removed += n
		if err != nil {
			slog.Error("[gc] component failed", "component", c.name, "err", err)
			report.errs = append(report.errs, fmt.Sprintf("%s: %v", c.name, err))
		}
	}
	return report
}

func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	// The body is optional (the pre-existing stub accepted anything). Only
	// an actual empty body is ignored; malformed or trailing JSON is a
	// client error, mirroring the optional-body handlers in assets.go.
	var req struct {
		DryRun bool `json:"dry_run"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxGCRequestBytes))
	if err := decoder.Decode(&req); err != nil {
		if !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	} else {
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			if err == nil {
				writeErr(w, http.StatusBadRequest, "invalid JSON: multiple values")
			} else {
				writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			}
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), gcTimeout)
	defer cancel()

	// Build collectors only for stores that actually exist. A missing
	// manager/DB/traffic store means that component has nothing to collect
	// (reported as 0), not an error — the handler must stay graceful on a
	// partially-initialised server.
	var evStats evidence.CollectStats
	trafficDays := 0
	var collectors []gcCollector
	if s != nil && s.m != nil && s.m.pg != nil {
		store := s.evidenceStore()
		collectors = append(collectors, gcCollector{
			name: gcComponentEvidence,
			run: func(ctx context.Context) (int64, error) {
				st, err := store.CollectCounted(ctx, time.Now())
				evStats = st
				// Removed counts storage objects: snapshot rows deleted
				// plus blob files unlinked. The breakdown is reported
				// separately below so the sum is not mistaken for a
				// count of logical evidence items.
				return st.SnapshotsDeleted + st.BlobsRemoved, err
			},
		})
		if tr := s.m.Traffic(); tr != nil {
			trafficDays = trafficRetentionDays(s.m.pg)
			collectors = append(collectors, gcCollector{
				name: gcComponentTraffic,
				run: func(ctx context.Context) (int64, error) {
					// Retention off (0) keeps traffic forever; GC must
					// not invent a window of its own. DeleteOlderThan
					// takes no context — the sweep runs to completion
					// under the traffic store's own writer lock, and
					// also reclaims traffic blobs internally.
					if trafficDays <= 0 {
						return 0, nil
					}
					cutoff := trafficRetentionCutoff(trafficDays, time.Now())
					if cutoff <= 0 {
						return 0, nil
					}
					return tr.DeleteOlderThan(cutoff)
				},
			})
		}
	}
	// archive: no collector — archivestore has no safe orphan sweep
	// (see the package comment above). Reported as 0 below.

	report := executeGC(ctx, req.DryRun, collectors)

	resp := map[string]any{
		"removed": report.removed,
		"dry_run": req.DryRun,
		"evidence": map[string]any{
			"removed":                       report.removedFor(gcComponentEvidence),
			"snapshots_deleted":             evStats.SnapshotsDeleted,
			"snapshots_marked_unreferenced": evStats.SnapshotsMarkedUnreferenced,
			"blobs_removed":                 evStats.BlobsRemoved,
		},
		"archive": map[string]any{"removed": 0},
		"traffic": map[string]any{
			"removed": report.removedFor(gcComponentTraffic),
			"days":    trafficDays,
		},
	}
	if len(report.errs) > 0 {
		resp["errors"] = report.errs
	}
	code := http.StatusOK
	if report.allFailed() {
		code = http.StatusInternalServerError
		resp["error"] = strings.Join(report.errs, "; ")
	}
	writeJSON(w, code, resp)
}
