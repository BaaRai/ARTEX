package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWsSearchExcludesInternalAndDeniedSubtrees(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Allowed user workspace files.
	mustWrite("reports/report-2026.pdf", "%PDF-1.4")
	mustWrite("exfil/docs/report-summary.txt", "ok")

	// Platform-internal, private, and sensitive root files that must never be indexed.
	denied := []string{
		"archives/report-archive.tar.gz",
		"browser-profiles/task-7/Cookies",
		"drafts/report-draft.txt",
		"egress-audit/report-audit.log",
		"evidence/blobs/ab/report-blob.bin",
		"exec-home/report-home.txt",
		"exec-scripts/report-script.sh",
		"noa/compaction-1.json",
		"sessions/report-session.json",
		"spill/report-spill.txt",
		"tasks/99/report-task.txt",
		"transcripts/report-transcript.jsonl",
		"traffic/_ca/report-secret.pem",
		".delete-staging/report-trash.txt",
		".delete-staging-7-1700000000/report-staged.txt",
		".exec-permissions-v1/report-perm.json",
		".tools/report-tool.py",
		"jwt.key",
		"secret.key",
		".env",
	}
	for _, rel := range denied {
		mustWrite(rel, "internal")
	}

	s := &Server{m: &Manager{dir: dir}}
	for _, q := range []string{"report", "Cookies", "compaction", "jwt.key", "secret.key", ".env"} {
		hits, _ := s.wsSearch(context.Background(), q, 30, 30)
		got := make(map[string]bool, len(hits))
		for _, h := range hits {
			got[h.Path] = true
		}
		if q == "report" {
			if !got["reports"] || !got["reports/report-2026.pdf"] || !got["exfil/docs/report-summary.txt"] {
				t.Fatalf("expected user workspace hits, got %+v", hits)
			}
		}
		for _, rel := range denied {
			if got[rel] {
				t.Fatalf("internal/denied path %q leaked into workspace search for %q: %+v", rel, q, hits)
			}
		}
	}
}

func TestWsSearchRejectsIntermediateSymlinkSwapInsideTTL(t *testing.T) {
	dir := t.TempDir()
	// Create denied traffic/_ca/mitmproxy-ca.pem and an allowed docs/sub/mitmproxy-ca.pem.
	caDir := filepath.Join(dir, "traffic", "_ca")
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "mitmproxy-ca.pem"), []byte("PRIVATE-CA-KEY-BYTES"), 0o600); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(dir, "docs", "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "mitmproxy-ca.pem"), []byte("benign"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: dir}}

	// Prime the cache while docs/sub is a real directory.
	beforeHits, _ := s.wsSearch(context.Background(), "mitmproxy-ca", 10, 10)
	if len(beforeHits) != 1 || beforeHits[0].Path != "docs/sub/mitmproxy-ca.pem" {
		t.Fatalf("expected initial hit before intermediate swap, got %+v", beforeHits)
	}

	// Swap the intermediate directory docs/sub for an in-root symlink to ../traffic/_ca.
	if err := os.RemoveAll(subDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "traffic", "_ca"), subDir); err != nil {
		t.Skipf("symlink creation unavailable on this OS/privilege level: %v", err)
	}

	// Cached search must reject the file because intermediate component docs/sub is now a symlink.
	afterHits, _ := s.wsSearch(context.Background(), "mitmproxy-ca", 10, 10)
	for _, h := range afterHits {
		if h.Path == "docs/sub/mitmproxy-ca.pem" {
			t.Fatalf("intermediate symlink swap leaked denied CA file through cached search: %+v", afterHits)
		}
	}
}

func TestWsSearchIndexingTrueToFalseTransition(t *testing.T) {
	dir := t.TempDir()
	// Create a shallow directory and a deeper directory so partial snapshot
	// captures the first batch while full build finishes the rest.
	for i := 0; i < 6; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("alpha_%02d.txt", i)), []byte("a"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deep := filepath.Join(dir, "sub", "deep")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "omega_target.txt"), []byte("z"), 0o644); err != nil {
		t.Fatal(err)
	}

	releaseFull := make(chan struct{})
	s := &Server{
		m: &Manager{dir: dir},
		wsSearchIdx: wsSearchIndexCache{
			partialEntries: 3,
			afterPartial: func() {
				<-releaseFull
			},
		},
	}

	// First search returns partial results immediately with indexing=true.
	partialHits, indexing := s.wsSearch(context.Background(), "alpha", 10, 10)
	if !indexing {
		t.Fatalf("expected indexing=true while full build is still blocked")
	}
	if len(partialHits) == 0 {
		t.Fatalf("expected non-empty partial hits while indexing=true")
	}

	// Allow the full background build to finish.
	close(releaseFull)
	for i := 0; i < 50; i++ {
		hits, stillIndexing := s.wsSearch(context.Background(), "omega_target", 10, 10)
		if !stillIndexing {
			if len(hits) != 1 || hits[0].Name != "omega_target.txt" {
				t.Fatalf("expected omega_target.txt after indexing completed, got %+v", hits)
			}
			return
		}
		// Yield briefly while the background goroutine finishes sealing the final chunk.
		s.wsSearchIdx.mu.Lock()
		ch := s.wsSearchIdx.ready
		s.wsSearchIdx.mu.Unlock()
		if ch != nil {
			<-ch
		}
	}
	t.Fatalf("timed out waiting for indexing to transition from true to false")
}

func TestWsSearchRejectsSymlinkSwapAfterIndexing(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "guarda-notes.txt")
	if err := os.WriteFile(target, []byte("normal"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: dir}}

	// Prime the index while target is a regular file.
	hits, _ := s.wsSearch(context.Background(), "guarda", 10, 10)
	if len(hits) != 1 || hits[0].Path != "guarda-notes.txt" {
		t.Fatalf("expected regular file hit before swap, got %+v", hits)
	}

	// Swap the cached file for a symlink within the TTL window.
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, target); err != nil {
		t.Skipf("symlink creation unavailable on this OS/privilege level: %v", err)
	}

	// Subsequent search using the cached index must reject the symlink via Lstat.
	afterHits, _ := s.wsSearch(context.Background(), "guarda", 10, 10)
	for _, h := range afterHits {
		if h.Path == "guarda-notes.txt" {
			t.Fatalf("symlink-swapped file leaked through cached search: %+v", afterHits)
		}
	}
}

func TestWsSearchEnforcesMemoryByteBound(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("bounded_document_%04d_payload_name.txt", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	const capBytes = 2048
	s := &Server{
		m: &Manager{dir: dir},
		wsSearchIdx: wsSearchIndexCache{
			maxBytes: capBytes,
		},
	}

	hits, _ := s.wsSearch(context.Background(), "bounded_document", 10, 10)
	if len(hits) == 0 {
		t.Fatalf("expected some hits before hitting byte cap")
	}
	if s.wsSearchIdx.idx == nil {
		t.Fatalf("expected index to be built")
	}
	if s.wsSearchIdx.idx.totalBytes > capBytes {
		t.Fatalf("index totalBytes = %d exceeds cap %d", s.wsSearchIdx.idx.totalBytes, capBytes)
	}
	totalIndexed := 0
	for _, ch := range s.wsSearchIdx.idx.chunks {
		totalIndexed += len(ch.entries)
	}
	if totalIndexed >= 200 {
		t.Fatalf("expected byte cap to stop indexing before all 200 files, indexed=%d", totalIndexed)
	}
}

func TestWsSearchTopKPrefersExactAndPrefixOverWeakFuzzy(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 120; i++ {
		name := fmt.Sprintf("g_u_a_r_d_a_%03d.txt", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("weak"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deep := filepath.Join(dir, "exfil", "DATEN-SERVER", "misc", "documents")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, fname := range []string{
		"guarda-backup-25-06-19-02-29.txt",
		"guarda-backup-25-06-19-02-30.txt",
	} {
		if err := os.WriteFile(filepath.Join(deep, fname), []byte("backup"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{m: &Manager{dir: dir}}
	hits, _ := s.wsSearch(context.Background(), "guarda", 10, 12)

	found := map[string]bool{}
	for _, h := range hits {
		found[h.Name] = true
	}
	for _, want := range []string{
		"guarda-backup-25-06-19-02-29.txt",
		"guarda-backup-25-06-19-02-30.txt",
	} {
		if !found[want] {
			t.Fatalf("expected deep prefix match %q to beat shallow weak fuzzy matches, got %+v", want, hits)
		}
	}
}

func TestGlobalSearchHTTPIncludesWorkspaceFilesAndIndexing(t *testing.T) {
	s, tok := newTestSearchServer(t)
	if err := os.WriteFile(filepath.Join(s.m.dir, "guarda-backup.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/search?q=guarda", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var body struct {
		Files    []fileSearchHit `json:"files"`
		Indexing bool            `json:"indexing"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Files) != 1 || body.Files[0].Name != "guarda-backup.txt" {
		t.Fatalf("expected guarda-backup.txt in HTTP search response, got %+v", body.Files)
	}
	if body.Indexing {
		t.Fatalf("expected indexing=false for tiny test workspace")
	}
}
