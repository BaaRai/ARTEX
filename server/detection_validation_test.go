package server

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/detectvalidate"
)

// The validation workspace's credentials are read once by main (detectvalidate.ConfigFromEnv) and must then be
// gone from the environment that agent shells inherit, or a worker could query the detection workspace itself.
func TestScrubSecretEnvRemovesDetectionCredentialsAndTunables(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh in PATH")
	}
	vars := map[string]string{
		detectvalidate.EnvWorkspaceID: "ws-secret", detectvalidate.EnvTenantID: "tenant-secret",
		detectvalidate.EnvClientID: "client-secret", detectvalidate.EnvClientSecret: "value-secret",
		detectvalidate.EnvEnabled: "1", detectvalidate.EnvIngestDelay: "10m", "ARTEX_DETECT_ADDED_LATER": "x",
	}
	for k, v := range vars {
		t.Setenv(k, v)
	}
	t.Setenv("ARTEX_SCRUB_KEEP", "kept")
	// ScrubSecretEnv unsets every secret for the rest of the process; t.Setenv makes the test restore the ones
	// other tests of this package need (ARTEX_PG_DSN above all).
	for _, k := range secretEnv {
		t.Setenv(k, "x-"+k)
	}

	// What main does, in this order.
	cfg := detectvalidate.ConfigFromEnv(func(k string) string { return vars[k] })
	ScrubSecretEnv()

	if !cfg.Enabled || cfg.Creds.ClientSecret != "value-secret" {
		t.Fatalf("config read before the scrub lost its values: %v", cfg)
	}
	out, err := exec.Command(sh, "-c", "env").Output()
	if err != nil {
		t.Fatal(err)
	}
	env := "\n" + string(out)
	for k := range vars {
		if strings.Contains(env, "\n"+k+"=") {
			t.Errorf("%s still reaches child processes", k)
		}
	}
	for _, leak := range []string{"ws-secret", "tenant-secret", "client-secret", "value-secret"} {
		if strings.Contains(env, leak) {
			t.Errorf("child environment holds %q", leak)
		}
	}
	if !strings.Contains(env, "\nARTEX_SCRUB_KEEP=kept\n") {
		t.Error("unrelated variable did not reach the child process")
	}
	have := map[string]bool{}
	for _, n := range SecretEnvNames() {
		have[n] = true
	}
	for _, n := range detectvalidate.CredentialEnvNames() {
		if !have[n] {
			t.Errorf("%s is not in the isolation start-up secret list", n)
		}
	}
}
