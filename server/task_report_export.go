package server

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/report"
)

// Task report export: GET /api/tasks/{id}/report/export builds a ZIP of CSV files for one task from
// one read-only database snapshot, in a private staging directory, validates it and only then
// serves it. A failure at any point answers with an error and never with a partial download.

const (
	reportMsgTooLarge = "the report is too large to export"
	reportMsgFailed   = "report export failed"
	reportStagingDir  = "export-staging"
)

// Limits and test seams. The values are the production ones; tests change them and put them back.
var (
	// reportExportMaxBytes is the limit of the uncompressed bundle.
	reportExportMaxBytes int64 = 2 << 30
	// reportExportDeadline bounds the whole request, including the database snapshot.
	reportExportDeadline = 10 * time.Minute
	// reportSortChunkBytes is the memory one on-disk sort chunk may hold.
	reportSortChunkBytes = 16 << 20
	// reportExportHook, when set, is called at "activity_row", "validate" and "serve"; an error fails the export.
	reportExportHook func(point string) error
	// reportExportObserver, when set, receives the statistics of every finished build.
	reportExportObserver func(reportBuildStats)
)

// reportBuildStats describes a finished build.
type reportBuildStats struct {
	SortChunks   int   // chunk files the on-disk sorts used
	Findings     int   // findings in the bundle
	ActivityRows int   // rows of activity.csv
	Bytes        int64 // uncompressed size of the bundle
}

// reportAudit is the content-free audit record of one request.
type reportAudit struct {
	start        time.Time
	task         string
	operator     string
	remote       string
	activity     string
	findings     int
	activityRows int
	bytes        int64
	truncated    int
	result       string // ok, denied, limit, busy, error, client_gone
}

// auditField makes a value safe for one key=value field of the audit line.
func auditField(s string) string {
	s = strings.ReplaceAll(logSafe(s), " ", "_")
	if s == "" {
		return "-"
	}
	return s
}

func (a *reportAudit) log() {
	log.Printf("[report-export] task=%s operator=%s remote=%s activity=%s findings=%d activity_rows=%d bytes=%d truncated_cells=%d duration_ms=%d result=%s",
		a.task, a.operator, a.remote, a.activity, a.findings, a.activityRows, a.bytes, a.truncated, time.Since(a.start).Milliseconds(), a.result)
}

// reportErrorClass names an export failure without echoing its text, which can carry data.
func reportErrorClass(err error) string {
	var pe *pgconn.PgError
	var path *fs.PathError
	class := "internal"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		class = "deadline"
	case errors.Is(err, context.Canceled):
		class = "canceled"
	case errors.As(err, &pe):
		class = "sqlstate=" + pe.Code
	case errors.As(err, &path):
		class = "fs op=" + path.Op
	}
	var se *stepError
	if errors.As(err, &se) {
		return "step=" + strings.ReplaceAll(se.step, " ", "_") + " class=" + class + " reason=" + reportErrorReason(err)
	}
	return "class=" + class + " reason=" + reportErrorReason(err)
}

// reportRemoveAll removes the staging directory; a test seam.
var reportRemoveAll = os.RemoveAll

// reportErrorReason names a known internal failure by a fixed code.
func reportErrorReason(err error) string {
	switch {
	case errors.Is(err, report.ErrEdgeOutsideExploration):
		return "lineage_edge_outside_exploration"
	case errors.Is(err, errStepCountMismatch):
		return "step_count_mismatch"
	case errors.Is(err, errUnexpectedStepKind):
		return "unexpected_step_kind"
	case errors.Is(err, errOrphanToolResult):
		return "orphan_tool_result"
	case errors.Is(err, errScrubFailed):
		return "scrub_failed"
	case errors.Is(err, db.ErrReportEdgeOutsideExploration):
		return "edge_outside_exploration"
	}
	return "unknown"
}

func reportHook(point string) error {
	if h := reportExportHook; h != nil {
		return h(point)
	}
	return nil
}

// taskReportExport is the route handler. The audit line is written for every request that reaches
// it, including the ones refused here (cookie or query token, bad parameters, unknown task).
// Requests without a valid bearer token are answered by the global authentication middleware
// first and get no audit line.
func (s *Server) taskReportExport(w http.ResponseWriter, r *http.Request) {
	a := &reportAudit{start: time.Now(), task: "-", operator: "-", remote: auditField(r.RemoteAddr), activity: "-", result: "denied"}
	defer a.log()
	s.requireBearerHeader(func(w http.ResponseWriter, r *http.Request) { s.runReportExport(w, r, a) })(w, r)
}

func (s *Server) runReportExport(w http.ResponseWriter, r *http.Request, a *reportAudit) {
	a.operator = auditField(operatorSubject(r))
	mode, ok := parseReportActivity(r.URL.Query())
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad parameter: activity must be linked, full or none")
		return
	}
	a.activity = mode
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	a.task = strconv.FormatInt(taskID, 10)
	if _, ok := s.m.Task(a.task); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		a.result = "error"
		return
	}

	fail := func(err error) {
		a.result = "error"
		if r.Context().Err() != nil {
			a.result = "client_gone"
		}
		log.Printf("[report-export-error] task=%s failed: %s", a.task, reportErrorClass(err))
		writeErr(w, http.StatusInternalServerError, reportMsgFailed)
	}

	root := filepath.Join(s.m.dir, reportStagingDir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		fail(step("staging", err))
		return
	}
	dir, err := os.MkdirTemp(root, "export-")
	if err != nil {
		fail(step("staging", err))
		return
	}
	defer func() {
		if err := reportRemoveAll(dir); err != nil {
			log.Printf("[report-export-error] task=%s cleanup failed %s", a.task, reportErrorClass(err))
		}
	}()

	ctx, cancel := context.WithTimeout(r.Context(), reportExportDeadline)
	defer cancel()
	b := newReportBuilder(ctx, dir, mode)
	res, err := b.build(pg, taskID, s.envLLM.APIKey, s.envLLM.Proxy)
	switch {
	case errors.Is(err, db.ErrReportTaskNotFound):
		writeErr(w, http.StatusNotFound, "task not found")
		return
	case errors.Is(err, errReportTooLarge):
		a.result = "limit"
		writeErr(w, http.StatusRequestEntityTooLarge, reportMsgTooLarge)
		return
	case err != nil:
		fail(err)
		return
	}
	a.findings, a.activityRows, a.bytes, a.truncated = res.stats.Findings, res.stats.ActivityRows, res.stats.Bytes, b.proc.truncated

	// The transaction is closed. Validate the archive, then serve it.
	if err := step("validate", reportHook("validate")); err != nil {
		fail(err)
		return
	}
	if err := step("validate", validateReportZip(res)); err != nil {
		fail(err)
		return
	}
	if reportExportObserver != nil {
		reportExportObserver(res.stats)
	}
	if err := step("serve", reportHook("serve")); err != nil {
		fail(err)
		return
	}
	f, err := os.Open(res.zipPath)
	if err != nil {
		fail(step("serve", err))
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="artex-task-%d-report-%sZ.zip"`, taskID, time.Now().UTC().Format("20060102-150405")))
	h.Set("X-Content-Type-Options", "nosniff")
	cw := &countingWriter{ResponseWriter: w}
	http.ServeContent(cw, r, "", time.Time{}, f)
	a.result = "ok"
	if cw.err != nil || r.Context().Err() != nil {
		a.result = "client_gone"
	}
}

// countingWriter remembers a failed write to the client.
type countingWriter struct {
	http.ResponseWriter
	err error
}

// WriteHeader restores no-store, which http.ServeContent drops from its error responses.
func (c *countingWriter) WriteHeader(code int) {
	c.ResponseWriter.Header().Set("Cache-Control", "no-store")
	c.ResponseWriter.WriteHeader(code)
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	if err != nil && c.err == nil {
		c.err = err
	}
	return n, err
}

// validateReportZip reopens the finished archive and reads every member through its checksum. The
// members must be exactly the expected ones, in order, with the sizes and hashes recorded when they
// were staged.
func validateReportZip(res *reportResult) error {
	zr, err := zip.OpenReader(res.zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	if len(zr.File) != len(res.members) {
		return fmt.Errorf("the archive has %d members, want %d", len(zr.File), len(res.members))
	}
	for i, entry := range zr.File {
		name := res.members[i]
		if entry.Name != name {
			return fmt.Errorf("member %d of the archive is %q, want %q", i, entry.Name, name)
		}
		rc, err := entry.Open()
		if err != nil {
			return err
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, rc)
		if err := errors.Join(copyErr, rc.Close()); err != nil {
			return fmt.Errorf("read member %s: %w", name, err)
		}
		if n != res.sizes[name] || hex.EncodeToString(h.Sum(nil)) != res.sums[name] {
			return fmt.Errorf("member %s differs from the staged file", name)
		}
	}
	return nil
}
