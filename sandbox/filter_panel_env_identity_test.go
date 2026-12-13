package sandbox

import "testing"

// The identity lane (ARTEX_IDENTITY_*) must survive FilterPanelEnv while the
// rest of the ARTEX_* family keeps being dropped from the panel env. See
// docs/superpowers/specs/2026-12-13-artex-identity-chain-design.md.
func TestFilterPanelEnvIdentityAllowlist(t *testing.T) {
	kvs := []string{
		"ARTEX_IDENTITY_USER_AGENT=artex/1.0 (engagement=FS-17)",
		"ARTEX_IDENTITY_ORIGINS=a.com,b.com",
		"ARTEX_BIN=nuclei",
		"ARTEX_CONFIG=/etc/artex/config.json",
		"ARTEX_BIND_ADDR=:8080",
		"HOME=/root",
		"PATH=/usr/bin",
	}
	got := FilterPanelEnv(kvs)

	if got["ARTEX_IDENTITY_USER_AGENT"] != "artex/1.0 (engagement=FS-17)" {
		t.Errorf("identity UA dropped: %q", got["ARTEX_IDENTITY_USER_AGENT"])
	}
	if got["ARTEX_IDENTITY_ORIGINS"] != "a.com,b.com" {
		t.Errorf("identity origins dropped: %q", got["ARTEX_IDENTITY_ORIGINS"])
	}
	for _, drop := range []string{"ARTEX_BIN", "ARTEX_CONFIG", "ARTEX_BIND_ADDR"} {
		if _, ok := got[drop]; ok {
			t.Errorf("%s survived the panel filter, want dropped", drop)
		}
	}
	if _, ok := got["HOME"]; ok {
		t.Error("HOME survived the panel filter, want dropped")
	}
	// PATH is reserved: the worker sets its own, the panel env never overrides it.
	if _, ok := got["PATH"]; ok {
		t.Error("PATH survived the panel filter, want dropped (reserved)")
	}
}
