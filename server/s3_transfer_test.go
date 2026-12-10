package server

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestS3TransferRoutesRequireAuth(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{m: &Manager{dir: t.TempDir()}, engine: &Engine{}, jwtKey: key}
	h := s.Handler()

	for _, ep := range []string{
		"/api/s3/transfer/to-s3",
		"/api/s3/transfer/to-workspace",
		"/api/s3/download-zip",
		"/api/workspace/download-zip",
	} {
		req := httptest.NewRequest(http.MethodPost, ep, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST %s unauthenticated = %d, want 401", ep, rec.Code)
		}
	}
}

func TestWorkspaceDownloadZip(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "top.txt"), []byte("hello top"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "nested", "inner.txt"), []byte("hello inner"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: dir}}
	req := httptest.NewRequest(http.MethodPost, "/api/workspace/download-zip", strings.NewReader(`{"paths":["top.txt","sub"]}`))
	rec := httptest.NewRecorder()
	s.wsDownloadZip(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Fatalf("Content-Type = %q, want application/zip", ct)
	}

	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("invalid zip: %v", err)
	}
	got := make(map[string]string)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		got[f.Name] = string(b)
	}
	if got["top.txt"] != "hello top" || got["sub/nested/inner.txt"] != "hello inner" || len(got) != 2 {
		t.Fatalf("unexpected zip contents: %+v", got)
	}
}
