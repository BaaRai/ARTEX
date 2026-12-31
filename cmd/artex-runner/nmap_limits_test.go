package main

import (
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestBuildBackendNmapLimits(t *testing.T) {
	dir := t.TempDir()
	for _, kv := range [][2]string{
		{sandbox.EnvRunnerBackend, "docker"},
		{sandbox.EnvWorkspaceRoot, dir},
		{sandbox.EnvAuditRoot, dir},
		{"DOCKER_HOST", ""},
		{"DOCKER_SOCK", dir + "/nonexistent.sock"},
	} {
		t.Setenv(kv[0], kv[1])
	}
	t.Setenv(sandbox.EnvNmapMaxProbes, "2048")
	t.Setenv(sandbox.EnvNmapScanBudgetSeconds, "900")
	if _, err := buildBackend(); err != nil {
		t.Fatalf("valid nmap limits rejected: %v", err)
	}
	t.Setenv(sandbox.EnvNmapMaxProbes, "65536")
	if _, err := buildBackend(); err == nil {
		t.Fatal("invalid ARTEX_NMAP_MAX_PROBES was accepted")
	}
	t.Setenv(sandbox.EnvNmapMaxProbes, "")
	t.Setenv(sandbox.EnvNmapScanBudgetSeconds, "0")
	if _, err := buildBackend(); err == nil {
		t.Fatal("invalid ARTEX_NMAP_SCAN_BUDGET_S was accepted")
	}
}
