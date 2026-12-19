package gitpolicy

import (
	"os"
	"strings"
	"testing"
)

func TestHostileKeyTableForceRowsAreDropped(t *testing.T) {
	seen := map[string]bool{}
	var forces int
	for _, r := range hostileKeys {
		name := r.Force
		if r.ForceHooks {
			name = "core.hooksPath"
		}
		if name == "" {
			continue
		}
		forces++
		if seen[name] {
			t.Fatalf("duplicate force %s", name)
		}
		seen[name] = true
		if !hostileDotted(strings.ToLower(name), "") && r.ValuePrefix == "" {
			t.Fatalf("force %s is not dropped", name)
		}
	}
	if forces != len(safeOverrides(NoHooksDir)) {
		t.Fatalf("force rows = %d, safeOverrides = %d", forces, len(safeOverrides(NoHooksDir)))
	}
}

func TestHostileOverrideReadsExtURLValue(t *testing.T) {
	if !hostileOverride("remote.origin.url=ext::/bin/sh -c id") {
		t.Fatal("clone --config remote.origin.url=ext:: was kept")
	}
	if hostileOverride("remote.origin.url=https://example.com") {
		t.Fatal("an https remote url was treated as hostile")
	}
	if !hostileOverride("submodule.x.url=ext::/bin/sh -c id") {
		t.Fatal("submodule url ext:: was kept")
	}
	if hostileOverride("submodule.x.url=https://example.com/sub.git") {
		t.Fatal("an https submodule url was treated as hostile")
	}
	if !hostileOverride("remote.origin.proxy=http://127.0.0.1:9") || !hostileOverride("remote.origin.proxy=") {
		t.Fatal("remote proxy was kept")
	}
	if !hostileOverride("http.sslVerify=false") || !hostileOverride("http.https://weak.example.sslVerify=false") {
		t.Fatal("http.sslVerify was kept")
	}
	if hostileOverride("remote.origin.url=https://example.com/repo.git") {
		t.Fatal("an https remote url was treated as hostile")
	}
	for _, p := range safeOverrides(NoHooksDir) {
		if p[0] == "protocol.ext.allow" && p[1] != "never" {
			t.Fatalf("protocol.ext.allow=%q, want never", p[1])
		}
	}
}

func TestAdmissionYAMLMatchesTable(t *testing.T) {
	body, err := os.ReadFile("../deploy/helm/artex/templates/admission.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, kv := range HelmGitConfigLists() {
		want := `(list "` + kv[0] + `" "` + kv[1] + `")`
		if !strings.Contains(text, want) {
			t.Errorf("admission.yaml lacks %s", want)
		}
	}
}

func TestScrubEnvUsesGitEnvTable(t *testing.T) {
	for _, name := range hostileGitEnvNames {
		if !ReservedGitEnv(name) || !ReservedGitEnv(strings.ToLower(name)) {
			t.Errorf("ReservedGitEnv(%s) = false", name)
		}
		got := ScrubEnv([]string{name + "=x", "KEEP=1"})
		if len(got) != 1 || got[0] != "KEEP=1" {
			t.Errorf("ScrubEnv kept %s: %v", name, got)
		}
	}
	if !ReservedGitEnv("GIT_CONFIG_KEY_0") || !ReservedGitEnv("GIT_CONFIG_VALUE_3") {
		t.Fatal("GIT_CONFIG_KEY_/VALUE_ prefixes not reserved")
	}
}
