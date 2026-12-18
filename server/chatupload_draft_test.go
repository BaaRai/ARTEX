package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestChatDraftDelete(t *testing.T) {
	dataDir := t.TempDir()
	createDeleteFixture(t, dataDir, filepath.Join("drafts", "d1", "uploads", "a.txt"), false)
	createDeleteFixture(t, dataDir, filepath.Join("drafts", "d2", "uploads", "b.txt"), false)
	s := &Server{m: &Manager{dir: dataDir}}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/api/chat/drafts/d1", nil)
	req.SetPathValue("id", "d1")
	s.chatDraftDelete(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	assertPathMissing(t, filepath.Join(dataDir, "drafts", "d1"))
	assertPathExists(t, filepath.Join(dataDir, "drafts", "d2", "uploads", "b.txt"))

	// Missing draft is idempotent.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/api/chat/drafts/missing", nil)
	req.SetPathValue("id", "missing")
	s.chatDraftDelete(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("missing draft status %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/api/chat/drafts/bad%2Fid", nil)
	req.SetPathValue("id", "bad/id")
	s.chatDraftDelete(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid id status %d: %s", rec.Code, rec.Body.String())
	}
}
