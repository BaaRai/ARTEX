package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestS3ConfigMaskingAndValidation(t *testing.T) {
	cfg := s3StorageConfig{
		Enabled:         true,
		Endpoint:        "https://s3.example.com",
		Region:          "eu-central-1",
		Bucket:          "my-bucket",
		AccessKeyID:     "AKIA123",
		SecretAccessKey: "super-secret",
		CryptEnabled:    true,
		CryptPassword:   "pw1",
		CryptSalt:       "pw2",
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}

	masked := cfg.masked()
	if masked.SecretAccessKey != s3SecretMask || masked.CryptPassword != s3SecretMask || masked.CryptSalt != s3SecretMask {
		t.Fatalf("expected all secrets masked, got %+v", masked)
	}

	restored := masked.mergeMasked(cfg)
	if restored.SecretAccessKey != "super-secret" || restored.CryptPassword != "pw1" || restored.CryptSalt != "pw2" {
		t.Fatalf("mergeMasked failed to preserve secrets: %+v", restored)
	}

	badEndpoint := cfg
	badEndpoint.Endpoint = "ftp://bad.example.com"
	if err := badEndpoint.normalizeAndValidate(); err == nil {
		t.Fatalf("expected invalid endpoint scheme to fail")
	}

	badPrefix := cfg
	badPrefix.Prefix = "../escape"
	if err := badPrefix.normalizeAndValidate(); err == nil {
		t.Fatalf("expected traversal prefix to fail")
	}

	// Independent Tor toggles + proxy validation.
	torUpOnly := cfg
	torUpOnly.TorForUploads = true
	torUpOnly.TorForDownloads = false
	torUpOnly.TorProxy = ""
	if err := torUpOnly.normalizeAndValidate(); err != nil {
		t.Fatalf("expected default Tor proxy when TorForUploads=true, got %v", err)
	}
	if torUpOnly.TorProxy != defaultS3TorProxy {
		t.Fatalf("expected default TorProxy %q, got %q", defaultS3TorProxy, torUpOnly.TorProxy)
	}

	badTor := cfg
	badTor.TorForDownloads = true
	badTor.TorProxy = "http://127.0.0.1:8080"
	if err := badTor.normalizeAndValidate(); err == nil {
		t.Fatalf("expected non-SOCKS5 Tor proxy scheme to fail")
	}
}

func TestSanitizeS3RelPath(t *testing.T) {
	if got, err := sanitizeS3RelPath("/docs/2026/"); err != nil || got != "docs/2026" {
		t.Fatalf("got (%q, %v), want (docs/2026, nil)", got, err)
	}
	for _, bad := range []string{"../secret", "a/../b", `a\b`, "a//b"} {
		if _, err := sanitizeS3RelPath(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestParseSingleByteRange(t *testing.T) {
	s, e, has, err := parseSingleByteRange("bytes=0-99", 1000)
	if err != nil || !has || s != 0 || e != 99 {
		t.Fatalf("bytes=0-99 => (%d,%d,%v,%v)", s, e, has, err)
	}
	s, e, has, err = parseSingleByteRange("bytes=-256", 1000)
	if err != nil || !has || s != 744 || e != 999 {
		t.Fatalf("bytes=-256 => (%d,%d,%v,%v)", s, e, has, err)
	}
	if _, _, _, err := parseSingleByteRange("bytes=2000-2010", 1000); err == nil {
		t.Fatalf("expected out-of-range error")
	}
}

func TestS3RoutesRequireAuth(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{m: &Manager{dir: t.TempDir()}, engine: &Engine{}, jwtKey: key}
	h := s.Handler()

	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/s3/config"},
		{http.MethodGet, "/api/s3/list"},
		{http.MethodGet, "/api/s3/read?path=a.txt"},
		{http.MethodGet, "/api/s3/download?path=a.txt"},
	} {
		req := httptest.NewRequest(ep.method, ep.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s unauthenticated = %d, want 401", ep.method, ep.path, rec.Code)
		}
	}
}
