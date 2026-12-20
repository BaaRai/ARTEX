package toolregistry

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestClassifyProbe(t *testing.T) {
	cases := []struct {
		name      string
		exit      int
		output    string
		err       error
		health    string
		installed bool
		version   string
	}{
		{"binary missing", 0, "", errors.New("exec: not found"), db.ToolHealthUnavailable, false, ""},
		{"ok with version", 0, "nuclei v3.1.0", nil, db.ToolHealthHealthy, true, "3.1.0"},
		{"ok no version", 0, "ready", nil, db.ToolHealthHealthy, true, ""},
		{"nonzero but output", 2, "usage: sqlmap 1.8", nil, db.ToolHealthDegraded, true, "1.8"},
		{"nonzero no output", 1, "", nil, db.ToolHealthUnavailable, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := ClassifyProbe(c.exit, c.output, c.err)
			if p.Health != c.health || p.Installed != c.installed || p.Version != c.version {
				t.Fatalf("got %+v want health=%s installed=%v version=%s", p, c.health, c.installed, c.version)
			}
		})
	}
}

func TestExtractVersion(t *testing.T) {
	cases := map[string]string{
		"nuclei v3.1.0":          "3.1.0",
		"ffuf version 2.1.0":     "2.1.0",
		"httpx 1.6.9 (projectd)": "1.6.9",
		"sqlmap/1.8.2#stable":    "1.8.2",
		"no version here":        "",
		"":                       "",
	}
	for in, want := range cases {
		if got := ExtractVersion(in); got != want {
			t.Errorf("ExtractVersion(%q)=%q want %q", in, got, want)
		}
	}
}

func TestMetaCanAutoChain(t *testing.T) {
	cases := []struct {
		name string
		m    *db.ToolRegistryMeta
		want bool
	}{
		{"nil allowed", nil, true},
		{"installed healthy", &db.ToolRegistryMeta{Installed: true, Health: db.ToolHealthHealthy}, true},
		{"operator only refused", &db.ToolRegistryMeta{Installed: true, OperatorOnly: true}, false},
		{"uninstalled refused", &db.ToolRegistryMeta{Installed: false}, false},
		{"unavailable refused", &db.ToolRegistryMeta{Installed: true, Health: db.ToolHealthUnavailable}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.m.CanAutoChain(); got != c.want {
				t.Fatalf("CanAutoChain=%v want %v", got, c.want)
			}
		})
	}
}

func TestClampResourceLimits(t *testing.T) {
	got := db.ClampResourceLimits(db.ResourceLimits{})
	if got.TimeoutSeconds != db.DefaultToolTimeoutSeconds || got.MemoryMB != db.DefaultToolMemoryMB || got.CPUMillis != db.DefaultToolCPUMillis {
		t.Fatalf("defaults not applied: %+v", got)
	}
	custom := db.ClampResourceLimits(db.ResourceLimits{TimeoutSeconds: 10, MemoryMB: 256, CPUMillis: 500})
	if custom.TimeoutSeconds != 10 || custom.MemoryMB != 256 || custom.CPUMillis != 500 {
		t.Fatalf("custom limits overwritten: %+v", custom)
	}
}

func TestBuiltinDefaultsIntrusiveGating(t *testing.T) {
	intrusive := map[string]bool{"sqlmap": true, "dalfox": true, "ffuf": true}
	for _, d := range BuiltinDefaults() {
		if intrusive[d.Key] {
			if !d.OperatorOnly || d.ActivityClass != db.ActivityIntrusive {
				t.Errorf("%s must be operator-only + intrusive, got operator_only=%v class=%s", d.Key, d.OperatorOnly, d.ActivityClass)
			}
		} else if d.OperatorOnly {
			t.Errorf("%s should not be operator-only", d.Key)
		}
		if d.License == "" {
			t.Errorf("%s missing license", d.Key)
		}
		if !db.ValidActivityClass(d.ActivityClass) {
			t.Errorf("%s invalid activity class %q", d.Key, d.ActivityClass)
		}
	}
}
