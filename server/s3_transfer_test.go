package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestS3TransferRoutesRequireAuth(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{m: &Manager{dir: t.TempDir()}, engine: &Engine{}, jwtKey: key}
	h := s.Handler()

	for _, ep := range []string{"/api/s3/transfer/to-s3", "/api/s3/transfer/to-workspace"} {
		req := httptest.NewRequest(http.MethodPost, ep, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST %s unauthenticated = %d, want 401", ep, rec.Code)
		}
	}
}
