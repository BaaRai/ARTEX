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

// argDefault pulls an ARG default out of a Dockerfile ("ARG NAME=value").
func argDefault(t *testing.T, file, name string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "ARG "+name+"="); ok {
			return strings.TrimRight(strings.TrimSuffix(v, "\\"), " ")
		}
	}
	return ""
}

// Reviewer fix-pass minor: the descriptions quote pinned versions — derive the
// expectation from the Dockerfiles themselves so a bump without the inventory
// (and vice-versa) fails here instead of drifting into the prompt.
func TestToolbeltDescriptionsPinImageVersions(t *testing.T) {
	nv := argDefault(t, "../Dockerfile.worker", "NODE_VERSION")
	pwc := argDefault(t, "../Dockerfile.worker", "PLAYWRIGHT_CLI_VERSION")
	if nv == "" || pwc == "" {
		t.Fatal("NODE_VERSION / PLAYWRIGHT_CLI_VERSION ARGs missing from Dockerfile.worker")
	}
	descOf := func(key string) string {
		for _, b := range toolbeltSeeds() {
			if b.Key == key {
				return b.Description
			}
		}
		return ""
	}
	if d := descOf("node"); !strings.Contains(d, "v"+nv) {
		t.Errorf("node description %q does not carry the image pin v%s", d, nv)
	}
	if d := descOf("playwright-cli"); !strings.Contains(d, pwc) {
		t.Errorf("playwright-cli description %q does not carry the image pin %s", d, pwc)
	}
	// Node shas must match the main image byte-for-byte (same tarball policy).
	for _, arg := range []string{"NODE_SHA256_AMD64", "NODE_SHA256_ARM64"} {
		w, m := argDefault(t, "../Dockerfile.worker", arg), argDefault(t, "../Dockerfile", arg)
		if w == "" || w != m {
			t.Errorf("%s drift: worker=%q main=%q", arg, w, m)
		}
	}
}

// dockerfileARGDefaults parses every "ARG NAME=value" line of a Dockerfile.
func dockerfileARGDefaults(t *testing.T, file string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "ARG "); ok {
			if name, def, has := strings.Cut(v, "="); has {
				out[name] = strings.TrimRight(strings.TrimSuffix(def, "\\"), " ")
			} else {
				out[name] = ""
			}
		}
	}
	return out
}

// Audit R1: the two images share version/sha ARGs by policy; today they agree
// on all of them. Generic guard — ANY future divergent default on a shared
// name fails here instead of surfacing as mystery bit-drift at deploy time.
func TestSharedDockerfileArgsStayInSync(t *testing.T) {
	main := dockerfileARGDefaults(t, "../Dockerfile")
	worker := dockerfileARGDefaults(t, "../Dockerfile.worker")
	checked := 0
	for name, mv := range main {
		wv, ok := worker[name]
		if !ok {
			continue // worker-only or main-only ARGs are legitimate (e.g. PW CLI)
		}
		// A bare "ARG NAME" declares without a default (main lets buildx/build.sh
		// feed TARGETOS/TARGETARCH); only two DECLARED defaults can drift.
		if mv == "" || wv == "" {
			continue
		}
		checked++
		if mv != wv {
			t.Errorf("ARG %s drift: Dockerfile=%q Dockerfile.worker=%q", name, mv, wv)
		}
	}
	if checked < 5 {
		t.Fatalf("expected the shared-ARG surface to be non-trivial, saw %d shared names", checked)
	}
}
