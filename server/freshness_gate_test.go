package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadFreshnessDoc(t *testing.T) {
	dir := t.TempDir()
	scripts := filepath.Join(dir, "scripts")
	if err := os.MkdirAll(scripts, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := `{
	  "generated_at": "` + freshToday() + `",
	  "kev": {"catalogVersion": "2026.12.30", "dateReleased": "2026-12-30T15:51:05.4745Z", "count": 1882},
	  "attack_pack": {"generated_at": "2026-12-31", "entries": 706},
	  "hints": [
	    {"cveID": "CVE-2026-50751", "vendorProduct": "Check Point Security Gateway", "name": "auth bypass", "dateAdded": "2026-12-01", "requiredAction": "apply updates", "target": "192.168.0.0/24"},
	    {"cveID": "CVE-2020-5902", "vendorProduct": "F5 BIG-IP", "name": "TMUI RCE", "dateAdded": "2020-06-30", "requiredAction": "apply updates", "target": "192.168.0.0/24"}
	  ]
	}`
	if err := os.WriteFile(filepath.Join(scripts, "target_cve_hints.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := loadFreshnessDoc(dir)
	if err != nil {
		t.Fatalf("loadFreshnessDoc: %v", err)
	}
	if got.KEV.CatalogVersion != "2026.12.30" || len(got.Hints) != 2 {
		t.Fatalf("unexpected doc: %+v", got)
	}
}

func TestLoadFreshnessDocMissing(t *testing.T) {
	dir := t.TempDir()
	// loadFreshnessDoc falls back to a repo-relative path, so point CWD at an
	// empty dir to make sure no stale file is picked up.
	orig, _ := os.Getwd()
	empty := t.TempDir()
	_ = os.Chdir(empty)
	t.Cleanup(func() { _ = os.Chdir(orig) })
	if _, err := loadFreshnessDoc(dir); err == nil {
		t.Fatal("expected not-exist error for empty dir")
	}
}

// newServerWithPack builds a Server whose data dir holds the given hints doc.
func newServerWithPack(t *testing.T, doc string) *Server {
	t.Helper()
	dir := t.TempDir()
	scripts := filepath.Join(dir, "scripts")
	if err := os.MkdirAll(scripts, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scripts, "target_cve_hints.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Server{m: &Manager{dir: dir}}
}

func TestFreshnessGuidanceStale(t *testing.T) {
	stale := `{"generated_at": "2020-01-01", "kev": {"catalogVersion": "x"}, "attack_pack": {"entries": 1}, "hints": [{"cveID": "CVE-1", "vendorProduct": "p", "name": "n", "dateAdded": "2020-01-01", "requiredAction": "a", "target": "t"}]}`
	s := newServerWithPack(t, stale)
	if got := s.freshnessGuidance(&Task{ID: "99"}); got != "" {
		t.Fatalf("stale pack should yield empty guidance, got %q", got)
	}
}

func TestFreshnessGuidanceFresh(t *testing.T) {
	fresh := `{"generated_at": "` + freshToday() + `", "kev": {"catalogVersion": "2026.12.30", "dateReleased": "2026-12-30T15:51:05Z", "count": 1882}, "attack_pack": {"generated_at": "` + freshToday() + `", "entries": 706}, "hints": [{"cveID": "CVE-2026-50751", "vendorProduct": "Check Point Security Gateway", "name": "auth bypass", "dateAdded": "2026-12-01", "requiredAction": "apply updates", "target": "192.168.0.0/24"}]}`
	s := newServerWithPack(t, fresh)
	got := s.freshnessGuidance(&Task{ID: "98"})
	if got == "" {
		t.Fatal("fresh pack should yield guidance")
	}
	for _, want := range []string{"CVE-2026-50751", "Freshness intel", "2026.12.30"} {
		if !strings.Contains(got, want) {
			t.Fatalf("guidance missing %q:\n%s", want, got)
		}
	}
}

func freshToday() string {
	return time.Now().UTC().Format("2006-01-02")
}
