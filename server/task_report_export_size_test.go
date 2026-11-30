package server

import (
	"archive/zip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// fileResponse is a ResponseWriter that streams the body to a file, so that a bundle of more than
// a gigabyte is not held in memory.
type fileResponse struct {
	header http.Header
	code   int
	f      *os.File
}

func (r *fileResponse) Header() http.Header { return r.header }

func (r *fileResponse) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
}

func (r *fileResponse) Write(p []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.f.Write(p)
}

// sizeFixture inserts the shared-ancestor fixture: one task, one shared intent with 2,500 tool
// pairs of about 8 KiB and 50 pairs of about 64 KiB, and 20 findings whose lineages all reach the
// shared intent through their own producing intents. It returns the task id.
func (e *exportEnv) sizeFixture() int64 {
	e.t.Helper()
	const (
		findings = 20
		pairs    = 2550 // 2,500 of 8 KiB, then 50 of 64 KiB
		bigFrom  = 2501 // first pair with the large payload
	)
	task, err := e.m.CreateTaskWithOptions("Synthetic description of the size task", "Synthetic goal of the size task", db.TaskCreateOptions{Name: "Synthetic size task"})
	if err != nil {
		e.t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	es := e.pg.Exploration(task.ExpID)

	shared := e.addNode(es, "intent", "done", "Synthetic shared ancestor intent")
	for i := 1; i <= findings; i++ {
		producer := e.addNode(es, "intent", "done", fmt.Sprintf("Synthetic producing intent %d", i))
		node := e.addNode(es, "finding", "confirmed", fmt.Sprintf("Synthetic finding node %d", i))
		e.link(es, shared, "derived_from", producer)
		e.link(es, producer, "yields", node)
		e.addFinding(taskID, node, "high", fmt.Sprintf("Synthetic finding %d", i))
	}

	// One statement inserts all 5,100 rows of the shared intent. Row n is the tool_use (odd n) or
	// the tool_result (even n) of pair p = (n+1)/2.
	e.exec(`WITH s AS (SELECT n, (n + 1) / 2 AS p FROM generate_series(1, $3::int) AS n)
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, created_at)
SELECT $1, $2, 'work#1',
       CASE WHEN n % 2 = 1 THEN 'tool_use' ELSE 'tool_result' END,
       'bash', 'tu-' || p::text, false,
       'Synthetic step ' || p::text,
       'Synthetic payload ' || p::text || ' ' || repeat('0123456789abcdef', CASE WHEN p >= $4::int THEN 4096 ELSE 512 END),
       '2026-01-01 00:00:00+00'::timestamptz + n * interval '1 second'
FROM s ORDER BY n`, task.ExpID, shared, pairs*2, bigFrom)
	return taskID
}

// TestReportExportSizeSharedAncestors is an opt-in size and performance check of the export with
// shared ancestors. It runs the production limits and chunk size and is skipped unless
// ARTEX_REPORT_EXPORT_SIZE_TEST=1.
func TestReportExportSizeSharedAncestors(t *testing.T) {
	if testing.Short() || os.Getenv("ARTEX_REPORT_EXPORT_SIZE_TEST") != "1" {
		t.Skip("opt-in size test: set ARTEX_REPORT_EXPORT_SIZE_TEST=1")
	}
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_size")
	taskID := e.sizeFixture()

	var stats reportBuildStats
	observed := false
	reportExportObserver = func(s reportBuildStats) {
		stats, observed = s, true
	}

	// The response is streamed to a file in the test directory.
	zipPath := filepath.Join(t.TempDir(), "export.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	resp := &fileResponse{header: http.Header{}, f: f}
	r := httptest.NewRequest("GET", exportPath(taskID, "activity=linked"), nil)
	r.RemoteAddr = "192.0.2.7:4242"
	r.Header.Set("Authorization", "Bearer "+e.token)

	// Sample the heap in use every 100 ms while the request runs.
	var peak uint64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	sample := func() {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapInuse > peak {
			peak = ms.HeapInuse
		}
	}
	go func() {
		defer close(sampled)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				sample()
				return
			case <-tick.C:
				sample()
			}
		}
	}()

	start := time.Now()
	e.s.Handler().ServeHTTP(resp, r)
	elapsed := time.Since(start)
	close(stop)
	<-sampled
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if resp.code != http.StatusOK {
		t.Fatalf("export: status %d, want 200", resp.code)
	}
	if !observed {
		t.Fatal("the observer received no build statistics")
	}
	t.Logf("wall time of the export request: %s (limit 180s)", elapsed.Round(time.Millisecond))
	t.Logf("peak HeapInuse: %d bytes (%.1f MiB, limit 256 MiB)", peak, float64(peak)/(1<<20))
	t.Logf("sort chunks: %d; findings: %d; activity rows: %d; bundle bytes: %d", stats.SortChunks, stats.Findings, stats.ActivityRows, stats.Bytes)

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("response is not a ZIP: %v", err)
	}
	defer zr.Close()
	var total uint64
	for _, entry := range zr.File {
		total += entry.UncompressedSize64
		t.Logf("member %-26s uncompressed %12d bytes (%8.2f MiB)", entry.Name, entry.UncompressedSize64, float64(entry.UncompressedSize64)/(1<<20))
		if !heavyMember[entry.Name] && entry.UncompressedSize64 >= 10<<20 {
			t.Errorf("member %s is %d bytes, want under 10 MiB", entry.Name, entry.UncompressedSize64)
		}
	}
	t.Logf("total uncompressed: %d bytes (%.1f MiB, limit 1.5 GiB)", total, float64(total)/(1<<20))

	if total >= 3<<29 { // 1.5 GiB, as 3 * 2^29 bytes
		t.Errorf("total uncompressed size %d bytes, want under 1.5 GiB", total)
	}
	if stats.SortChunks <= 1 {
		t.Errorf("the on-disk sort used %d chunk(s), want more than one", stats.SortChunks)
	}
	if elapsed >= 180*time.Second {
		t.Errorf("the export took %s, want under 180s", elapsed)
	}
	if peak >= 256<<20 {
		t.Errorf("peak HeapInuse %d bytes, want under 256 MiB", peak)
	}
}

// heavyMember names the members that carry the shared steps and the payloads.
var heavyMember = map[string]bool{"activity.csv": true, "finding_steps.csv": true, "reproduction.csv": true}
