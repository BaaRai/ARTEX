package detectvalidate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestConfigFromEnvDefaultsOff(t *testing.T) {
	if c := ConfigFromEnv(envMap(nil)); c.Enabled {
		t.Error("on by default")
	}
	full := map[string]string{EnvWorkspaceID: "w", EnvTenantID: "t", EnvClientID: "c", EnvClientSecret: "s"}
	if c := ConfigFromEnv(envMap(full)); c.Enabled {
		t.Error("credentials alone switch it on")
	}
	full[EnvEnabled] = "1"
	full[EnvIngestDelay] = "25m"
	full[EnvSamples] = "on"
	full[EnvSigmaArgs] = "--pipeline /etc/p.yml"
	full[EnvLiveness] = `{"iis":"W3CIISLog"}`
	c := ConfigFromEnv(envMap(full))
	if !c.Enabled || c.MinAge != 25*time.Minute || c.SampleRows != MaxSampleRowsHard || len(c.SigmaArgs) != 2 || c.Liveness["iis"] != "W3CIISLog" {
		t.Errorf("%+v", c)
	}
	delete(full, EnvClientSecret)
	if c := ConfigFromEnv(envMap(full)); c.Enabled {
		t.Error("on with an incomplete credential set")
	}
	if strings.Contains(ConfigFromEnv(envMap(full)).String(), "w") && strings.Contains(ConfigFromEnv(envMap(full)).String(), "secret") {
		t.Error("string form")
	}
}

func TestBuild(t *testing.T) {
	if v, err := (Config{}).Build(""); v != nil || err != nil {
		t.Errorf("off: %v %v", v, err)
	}
	v, err := Config{Enabled: true, Creds: testCreds, SigmaCompiler: "/bin/true"}.Build(":8788")
	if err != nil || v == nil || !v.Enabled() {
		t.Errorf("on: %v %v", v, err)
	}
}

func TestBuildRefusesTheRecordingProxy(t *testing.T) {
	for _, p := range []string{"http://127.0.0.1:8788", "http://localhost:8788", "http://0.0.0.0:8788"} {
		if _, err := (Config{Enabled: true, Creds: testCreds, EgressProxy: p}).Build(":8788"); err == nil {
			t.Errorf("%s accepted as detection proxy", p)
		}
	}
	if _, err := (Config{Enabled: true, Creds: testCreds, EgressProxy: "http://127.0.0.1:8788"}).Build("127.0.0.1:8788"); err == nil {
		t.Error("exact recording proxy accepted")
	}
	if v, err := (Config{Enabled: true, Creds: testCreds, EgressProxy: "http://proxy.internal:3128"}).Build(":8788"); err != nil || v == nil {
		t.Errorf("other proxy: %v", err)
	}
}

func TestCredentialsFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "c.json")
	body := `{"tenant_id":"` + testCreds.TenantID + `","client_id":"` + testCreds.ClientID + `","client_secret":"file-secret","workspace_id":"` + testCreds.WorkspaceID + `"}`
	if err := os.WriteFile(good, []byte(body), 0o400); err != nil {
		t.Fatal(err)
	}
	c, err := LoadCredentialsFile(good)
	if err != nil || c.ClientSecret != "file-secret" {
		t.Fatalf("%v %v", c, err)
	}
	// The file wins over the environment, and the file's content is not echoed on failure.
	cfg := ConfigFromEnv(envMap(map[string]string{EnvEnabled: "1", EnvCredsFile: good, EnvClientSecret: "env-secret"}))
	if !cfg.Enabled || cfg.Creds.ClientSecret != "file-secret" {
		t.Errorf("%+v", cfg)
	}
	open := filepath.Join(dir, "open.json")
	_ = os.WriteFile(open, []byte(body), 0o644)
	_, err = LoadCredentialsFile(open)
	if err == nil || strings.Contains(err.Error(), "file-secret") {
		t.Errorf("group/other readable file: %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"tenant_id":"x","extra":"file-secret"}`), 0o400)
	if _, err := LoadCredentialsFile(bad); err == nil || strings.Contains(err.Error(), "file-secret") {
		t.Errorf("bad json: %v", err)
	}
	if _, err := LoadCredentialsFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file")
	}
	cfg = ConfigFromEnv(envMap(map[string]string{EnvEnabled: "1", EnvCredsFile: open}))
	if _, err := cfg.Build(""); err == nil {
		t.Error("Build ignored the credentials file error")
	}
}
