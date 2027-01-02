//go:build linux

package server

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const sealHelperEnv = "ARTEX_SEAL_TEST_HELPER"

// sealHelper is the server's start sequence in miniature: seal, scrub, then report
// what the kernel environment block and a child process see. It runs in the
// re-executed image, where SealProcessEnv restores the values from the handoff.
func sealHelper() {
	SealProcessEnv()
	proc, err := os.ReadFile("/proc/self/environ")
	if err != nil {
		fmt.Printf("SEAL error %v\n", err)
		return
	}
	fmt.Printf("SEAL proc %x\n", proc)
	for _, k := range secretEnv {
		v, ok := os.LookupEnv(k)
		fmt.Printf("SEAL value %s %x %t\n", k, v, ok)
	}
	ScrubSecretEnv()
	// -0 ends each entry with NUL, so a value holding "\nKEY=..." stays inside its entry.
	child, err := exec.Command("env", "-0").Output()
	if err != nil {
		fmt.Printf("SEAL error %v\n", err)
		return
	}
	fmt.Printf("SEAL child %x\n", child)
	fmt.Println("SEAL done")
}

// TestSealedEnvironmentHandoff starts the test binary with the secrets in its
// environment, as the server is started. The kernel environment block of the sealed
// image and the environment of a child must hold none of the secret names, and the
// values restored in the process must equal the originals, including empty and
// multi-line ones.
func TestSealedEnvironmentHandoff(t *testing.T) {
	if os.Getenv(sealHelperEnv) == "1" {
		sealHelper()
		return
	}
	t.Parallel()
	want := map[string]string{
		"ARTEX_PG_DSN":      "postgres://artex:p@ss@db.internal/artex?sslmode=disable\nsecond line\twith tab",
		"ARTEX_PG_PASSWORD": "p/ss w@rd?#%",
		"ARTEX_SECRET_KEY":  "",
		"ANTHROPIC_API_KEY": "sk-ant-test",
		"OPENAI_API_KEY":    "=leading-equals",
		// The Bedrock gateway reads a bearer token and supports multiline headers.
		"ARTEX_LLM_API_KEY":        "synthetic-gateway-token",
		"ARTEX_LLM_CUSTOM_HEADERS": "X-Example-Secret: synthetic-header-value\nX-Example-Route: demo",
		// Proxy and endpoint URLs can carry credentials in their userinfo.
		"ARTEX_LLM_PROXY":                    "http://proxyuser:proxypass@proxy.internal:3128",
		"ARTEX_LLM_BASE_URL":                 "https://apiuser:apipass@llm.internal/v1",
		"ARTEX_ARCHIVE_S3_ACCESS_KEY_ID":     "AKIATESTONLY",
		"ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY": "s3-secret-test",
		"ARTEX_ARCHIVE_S3_SESSION_TOKEN":     "",
		// The bearer token of the world model service.
		"ARTEX_JEPA_TOKEN": "synthetic-world-model-token",
		// The OTLP exporter's headers, which usually carry the collector's credential.
		"OTEL_EXPORTER_OTLP_HEADERS":        "Authorization=Basic c3ludGhldGljOnRlc3Q=",
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS": "Authorization=Bearer synthetic-collector-token",
		// Ambient AWS credentials the archive store reads when it has no override.
		"AWS_ACCESS_KEY_ID":                      "AKIAAMBIENTTEST",
		"AWS_ACCESS_KEY":                         "AKIAALTERNATETEST",
		"AWS_SECRET_ACCESS_KEY":                  "ambient-secret-test",
		"AWS_SECRET_KEY":                         "alternate-secret-test",
		"AWS_SESSION_TOKEN":                      "",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI":     "http://127.0.0.1:8080/credentials?id=1",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/test",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN":      "container-token-test",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "/var/run/secrets/token-file",
		"AWS_WEB_IDENTITY_TOKEN_FILE":            "/var/run/secrets/token",
		"AWS_ROLE_ARN":                           "arn:aws:iam::123456789012:role/test",
	}
	// Not os.Environ(): the checks below look for the names anywhere in the block, so
	// a variable of the host whose value contains one of them would fail the test.
	env := []string{sealHelperEnv + "=1"}
	for _, k := range []string{"PATH", "HOME", "TMPDIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range want {
		env = append(env, k+"="+v)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSealedEnvironmentHandoff$")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}

	var proc, child []byte
	got := map[string]string{}
	seen := map[string]bool{}
	done := false
	for line := range strings.SplitSeq(string(out), "\n") {
		if !strings.HasPrefix(line, "SEAL ") {
			continue
		}
		f := strings.Split(line, " ")
		switch f[1] {
		case "error":
			t.Fatalf("helper: %s", line)
		case "proc":
			proc = mustHex(t, f[2])
		case "child":
			child = mustHex(t, f[2])
		case "value":
			// SEAL value NAME <hex> <present>; the hex part is empty for an empty value.
			name, present := f[2], f[len(f)-1]
			hexPart := ""
			if len(f) == 5 {
				hexPart = f[3]
			}
			if present != "true" {
				t.Fatalf("%s is not set after sealing", name)
			}
			got[name] = string(mustHex(t, hexPart))
			seen[name] = true
		case "done":
			done = true
		}
	}
	if !done {
		t.Fatalf("helper did not finish:\n%s", out)
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("%s missing from the helper report", name)
		}
		if got[name] != want[name] {
			t.Errorf("%s restored as %q, want %q", name, got[name], want[name])
		}
	}
	for name := range want {
		if envEntryHasKey(proc, 0, name) {
			t.Errorf("kernel environment block still holds %s", name)
		}
		if envEntryHasKey(child, 0, name) {
			t.Errorf("child process environment holds %s", name)
		}
	}
}

// envEntryHasKey checks environment entries by key, not by substring anywhere in
// a value. Both inputs are NUL-separated: /proc/self/environ and `env -0` output.
func envEntryHasKey(data []byte, sep byte, key string) bool {
	prefix := []byte(key + "=")
	for _, entry := range bytes.Split(data, []byte{sep}) {
		if bytes.HasPrefix(entry, prefix) {
			return true
		}
	}
	return false
}

// TestEnvEntryHasKeyIgnoresValueContents: a value that holds a newline and a secret
// key must not be read as a separate entry.
func TestEnvEntryHasKeyIgnoresValueContents(t *testing.T) {
	data := []byte("UNRELATED=x\nARTEX_PG_DSN=y\x00PATH=/bin\x00")
	if envEntryHasKey(data, 0, "ARTEX_PG_DSN") {
		t.Error("ARTEX_PG_DSN inside another entry's value was reported as a key")
	}
	if !envEntryHasKey(data, 0, "PATH") {
		t.Error("PATH entry was not found")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}
