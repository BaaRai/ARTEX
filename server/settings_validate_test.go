package server

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	_ "modernc.org/sqlite"
)

func settingsTestServer(t *testing.T) (*Server, *sql.DB) {
	t.Helper()
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`
CREATE TABLE settings (
    key TEXT PRIMARY KEY, value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);`); err != nil {
		t.Fatal(err)
	}
	return &Server{m: &Manager{pg: &db.DB{DB: raw}}}, raw
}

func TestPutSettingsRejectsBeforeWrite(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	off, _ := egress.ProfileByName("off")

	for _, tc := range []struct {
		name string
		body string
	}{
		{"noise profile with bad triage threshold", `{"noise_profile":"quiet","triage_min_confidence":2}`},
		{"noise profile with negative triage profile", `{"noise_profile":"quiet","triage_profile_id":-1}`},
		{"noise profile with bad retention", `{"noise_profile":"quiet","traffic_retention_days":-1}`},
		{"retention with zero workers", `{"traffic_retention_days":7,"workers":0}`},
		{"noise profile with negative workers", `{"noise_profile":"quiet","workers":-1}`},
		{"workers with bad global proxy scheme", `{"workers":4,"global_proxy":"ftp://proxy.example"}`},
		{"retention with global proxy missing a scheme", `{"traffic_retention_days":7,"global_proxy":"proxy.example:8080"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			egress.SetProfile(off)
			s, raw := settingsTestServer(t)
			rec := httptest.NewRecorder()
			s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(tc.body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
			}
			var n int
			if err := raw.QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				rows, _ := raw.Query(`SELECT key, value FROM settings`)
				defer rows.Close()
				var stored []string
				for rows.Next() {
					var k, v string
					_ = rows.Scan(&k, &v)
					stored = append(stored, k+"="+v)
				}
				t.Errorf("rejected request stored %v", stored)
			}
			if got := egress.CurrentProfile().Name; got != "off" {
				t.Errorf("rejected request switched the noise profile to %q", got)
			}
		})
	}
}
