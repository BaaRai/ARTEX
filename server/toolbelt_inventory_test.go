package server

import (
	"os"
	"strings"
	"testing"
)

// Onda 10 / E4 drift guard: every toolbelt seed MUST exist in Dockerfile.worker
// (apt list or npm install), and every apt bin the image installs for the
// toolbelt MUST be seeded — the agent's Bash-description hint and the real
// container are pinned together by this test and the docker e2e case.

func TestToolbeltSeedsMatchDockerfileWorker(t *testing.T) {
	raw, err := os.ReadFile("../Dockerfile.worker")
	if err != nil {
		t.Fatalf("read Dockerfile.worker: %v", err)
	}
	dockerfile := string(raw)

	seen := map[string]bool{}
	for _, b := range toolbeltSeeds() {
		if b.Key == "" || strings.TrimSpace(b.Description) == "" {
			t.Fatalf("seed %q has empty key/description", b.Key)
		}
		if seen[b.Key] {
			t.Fatalf("duplicate seed key %q", b.Key)
		}
		seen[b.Key] = true
		if !strings.Contains(dockerfile, b.Key) {
			t.Errorf("seed %q is not declared anywhere in Dockerfile.worker — drift", b.Key)
		}
	}

	// The apt-installed brute-force suite must all be seeded, not just present.
	for _, bin := range []string{"hydra", "john", "hashcat", "ncrack", "sshpass"} {
		if !strings.Contains(dockerfile, bin) {
			t.Errorf("Dockerfile.worker lost apt bin %q", bin)
		}
		if !seen[bin] {
			t.Errorf("apt bin %q installed but not seeded into the toolbelt hints", bin)
		}
	}
	// The playwright lane travels as an npm pin; the seed key is the CLI name.
	if !strings.Contains(dockerfile, "@playwright/cli@") {
		t.Error("Dockerfile.worker lost the @playwright/cli pin")
	}
	if !seen["playwright-cli"] {
		t.Error("playwright-cli installed but not seeded")
	}
}

func TestToolbeltSeedDescriptionsUnique(t *testing.T) {
	byDesc := map[string]string{}
	for _, b := range toolbeltSeeds() {
		if prior, dup := byDesc[b.Description]; dup {
			t.Errorf("descriptions of %q and %q are identical", prior, b.Key)
		}
		byDesc[b.Description] = b.Key
	}
}
