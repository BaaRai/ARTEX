package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// The startup mode is the persisted setting first, then the environment, then
// the secure default.
func TestEffectiveSandboxMode(t *testing.T) {
	for _, tc := range []struct {
		name      string
		env       string
		stored    string
		hasStored bool
		want      string
	}{
		{"default is required", "", "", false, sandbox.ModeRequired},
		{"env off", sandbox.ModeOff, "", false, sandbox.ModeOff},
		{"env required", sandbox.ModeRequired, "", false, sandbox.ModeRequired},
		{"setting off wins over env required", sandbox.ModeRequired, sandbox.ModeOff, true, sandbox.ModeOff},
		{"setting required wins over env off", sandbox.ModeOff, sandbox.ModeRequired, true, sandbox.ModeRequired},
		{"invalid stored falls back to env", sandbox.ModeOff, "loose", true, sandbox.ModeOff},
		{"invalid stored falls back to default", "", "loose", true, sandbox.ModeRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := EffectiveSandboxMode(tc.env, tc.stored, tc.hasStored); got != tc.want {
				t.Fatalf("EffectiveSandboxMode(%q, %q, %v) = %q, want %q", tc.env, tc.stored, tc.hasStored, got, tc.want)
			}
		})
	}
}

// The settings API stores sandbox_mode, rejects an invalid value, reports both
// the stored choice and the mode this process runs, and a stored value is what
// SandboxModeFromSetting returns at startup.
func TestSandboxModeSettingRoundTrip(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, SettingSandboxMode) })
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, SettingSandboxMode)
	s.sandboxMode = sandbox.ModeRequired

	put := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		return rec
	}

	if rec := put(`{"sandbox_mode":"off"}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if v, ok, err := SandboxModeFromSetting(pg); err != nil || !ok || v != sandbox.ModeOff {
		t.Fatalf("stored mode = %q, %v, %v", v, ok, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(put(`{}`).Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["sandbox_mode"] != sandbox.ModeOff {
		t.Fatalf("payload sandbox_mode = %v", payload["sandbox_mode"])
	}
	// The running process keeps its mode until restart.
	if payload["sandbox_mode_effective"] != sandbox.ModeRequired {
		t.Fatalf("payload sandbox_mode_effective = %v", payload["sandbox_mode_effective"])
	}

	if rec := put(`{"sandbox_mode":"loose"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid mode status = %d, want 400", rec.Code)
	}
	if v, _, _ := SandboxModeFromSetting(pg); v != sandbox.ModeOff {
		t.Fatalf("an invalid request changed the stored mode to %q", v)
	}

	if rec := put(`{"sandbox_mode":"required"}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if v, ok, err := SandboxModeFromSetting(pg); err != nil || !ok || v != sandbox.ModeRequired {
		t.Fatalf("stored mode = %q, %v, %v", v, ok, err)
	}
	// An invalid stored value is ignored, never trusted.
	if _, err := pg.Exec(`UPDATE settings SET value='broken' WHERE key=$1`, SettingSandboxMode); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := SandboxModeFromSetting(pg); err != nil || ok || v != "" {
		t.Fatalf("invalid stored mode accepted: %q, %v, %v", v, ok, err)
	}
}
