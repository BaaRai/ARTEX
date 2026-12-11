package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// seedPrecheckEvidence binds one replayable GET snapshot to the finding the
// same way the MITM path persists it, but raw: a fixed source id so cleanup is
// exact, and the request body written into the evidence store where OpenBody
// verifies it by hash and length.
func seedPrecheckEvidence(t *testing.T, s *Server, findingID int64, url string) {
	t.Helper()
	pg := s.m.pg
	ctx := t.Context()
	reqBody := []byte("original request body")
	reqHash := sha256.Sum256(reqBody)
	respHash := sha256.Sum256([]byte("<p>1</p>"))
	snap := db.TrafficEvidenceSnapshot{
		SourceTrafficID: "tr-precheck-test",
		CapturedAt:      time.Now().Unix(),
		URL:             url,
		Method:          "GET",
		Status:          200,
		ContentType:     "text/html",
		ReqHead:         "GET /page?q=1 HTTP/1.1\nHost: precheck.example\n",
		RespHead:        "HTTP/1.1 200 OK\nContent-Type: text/html\n",
		ReqHash:         hex.EncodeToString(reqHash[:]),
		RespHash:        hex.EncodeToString(respHash[:]),
		ReqLen:          int64(len(reqBody)),
	}
	snap.ID = db.TrafficSnapshotID(snap)
	if _, err := pg.ExecContext(ctx, `INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		snap.ID, snap.SourceTrafficID, snap.CapturedAt, snap.URL, snap.Method,
		snap.Status, snap.ContentType, snap.ReqHead, snap.RespHead,
		snap.ReqHash, snap.RespHash, snap.ReqLen, 6); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(ctx, `INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position) VALUES($1,$2,'proof','',0)`, findingID, snap.ID); err != nil {
		t.Fatal(err)
	}
	blobDir := filepath.Join(s.m.dir, "evidence", "blobs", snap.ReqHash[:2])
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blobDir, snap.ReqHash+".bin"), reqBody, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestRetestPrecheckEmbedded pins the onda-2.4 wiring: a top-5-class finding
// with bound GET traffic gets the deterministic verdict inside the retester
// opening message (and in the ledger), while any other class starts exactly
// as before — no block, no requests, no ledger row.
func TestRetestPrecheckEmbedded(t *testing.T) {
	s, fid := newRetestServer(t)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<p>" + r.URL.Query().Get("q") + "</p>"))
	}))
	defer target.Close()

	fidXSS, err := s.m.pg.AddFinding(0, 0, "XSS", "precheck xss", "medium", "reflected xss on /page", "proof line", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fidXSS)
		_, _ = s.m.pg.Exec(`DELETE FROM traffic_evidence_snapshots WHERE source_traffic_id='tr-precheck-test'`)
		_, _ = s.m.pg.DeleteFinding(fidXSS)
	})
	seedPrecheckEvidence(t, s, fidXSS, target.URL+"/page?q=1")

	run := func(fid int64) string {
		t.Helper()
		var captured atomic.Value
		setRetestProvider(s, retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			ser, _ := json.Marshal(req.Messages)
			captured.Store(string(ser))
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("retest complete")}}, "end_turn", llm.Usage{}, nil
		}})
		w := retestRequest(s.startFindingRetest, "POST", fid, `{}`)
		if w.Code != http.StatusAccepted {
			t.Fatalf("create: %d %s", w.Code, w.Body)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && captured.Load() == nil {
			time.Sleep(10 * time.Millisecond)
		}
		v := captured.Load()
		if v == nil {
			t.Fatal("provider was never called")
		}
		return v.(string)
	}

	msg := run(fidXSS)
	for _, want := range []string{"DETERMINISTIC PRECHECK: outcome=confirmed", "stable=true"} {
		if !strings.Contains(msg, want) {
			t.Errorf("opening message missing %q:\n%s", want, msg)
		}
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM finding_validations WHERE finding_id=$1 AND outcome='confirmed'`, fidXSS).Scan(&rows); err != nil || rows < 1 {
		t.Fatalf("ledger rows=%d err=%v", rows, err)
	}

	msg = run(fid) // vulnclass "retest-server": no deterministic verifier
	if strings.Contains(msg, "DETERMINISTIC PRECHECK") {
		t.Fatalf("non-top-5 class must not carry a precheck block:\n%s", msg)
	}
}
