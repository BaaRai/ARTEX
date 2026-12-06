package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestWsSearchFindsFoldersAndFilesAndSkipsDenied(t *testing.T) {
	dir := t.TempDir()
	mustMkdir := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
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

	mustMkdir("reports/screenshots")
	mustWrite("reports/report-2026.pdf", "%PDF-1.4")
	mustWrite("reports/screenshots/login_report.png", "png")
	// Denied platform-internal subtree must never show up in search results.
	mustWrite("traffic/_ca/report-secret.pem", "secret")
	mustWrite("archives/report-archive.tar.gz", "archive")

	s := &Server{m: &Manager{dir: dir}}
	hits := s.wsSearch(context.Background(), "report", 10, 10)

	got := make(map[string]bool, len(hits))
	for _, h := range hits {
		got[h.Path] = h.Dir
	}

	if isDir, ok := got["reports"]; !ok || !isDir {
		t.Fatalf("expected folder 'reports' in search hits, got %+v", hits)
	}
	if isDir, ok := got["reports/report-2026.pdf"]; !ok || isDir {
		t.Fatalf("expected file 'reports/report-2026.pdf' in search hits, got %+v", hits)
	}
	if isDir, ok := got["reports/screenshots/login_report.png"]; !ok || isDir {
		t.Fatalf("expected nested file 'reports/screenshots/login_report.png' in search hits, got %+v", hits)
	}
	if _, ok := got["traffic/_ca/report-secret.pem"]; ok {
		t.Fatalf("denied subtree traffic/_ca leaked into search results: %+v", hits)
	}
	if _, ok := got["archives/report-archive.tar.gz"]; ok {
		t.Fatalf("denied subtree archives leaked into search results: %+v", hits)
	}
}

func TestWsSearchFuzzyMatchesFoldersAndFiles(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{
		"example_privat",
		"testprivat",
		"privatmann",
		"daten14_vol1_PRIVAT/Bilder2017",
		".exec-permissions-v1/privat_internal",
	} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{m: &Manager{dir: dir}}

	hits := s.wsSearch(context.Background(), "privat", 10, 10)
	got := make(map[string]bool, len(hits))
	for _, h := range hits {
		got[h.Path] = h.Dir
	}
	for _, want := range []string{"example_privat", "testprivat", "privatmann", "daten14_vol1_PRIVAT"} {
		if !got[want] {
			t.Fatalf("expected folder %q in 'privat' search hits, got %+v", want, hits)
		}
	}
	if got[".exec-permissions-v1/privat_internal"] {
		t.Fatalf("internal .exec-permissions-v1 directory should be skipped, got %+v", hits)
	}

	// Fuzzy subsequence match: "bilder17" -> "Bilder2017"
	fuzzyHits := s.wsSearch(context.Background(), "bilder17", 10, 10)
	found := false
	for _, h := range fuzzyHits {
		if h.Name == "Bilder2017" && h.Dir {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected fuzzy match 'Bilder2017' for query 'bilder17', got %+v", fuzzyHits)
	}
}
