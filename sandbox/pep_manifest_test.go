package sandbox

// PR3 tests for the canonical CompiledScopeManifest builder. The golden test
// runs the actual vendored Python contract (pep/rhodawk/contracts/scope.py)
// and requires byte-for-byte hash equality with Go, plus a 1-byte tamper
// failing loudly in BOTH implementations.

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// pepGoldenManifestSource is the vendored pep/ directory, relative to this
// package's directory (go test runs with CWD = sandbox/).
const pepGoldenManifestSource = "../pep"

// manifestInputGolden mirrors the smoke fixture geometry so the golden test
// exercises exactly the fields the PEP ships with. Note the mixed case:
// Python's _normalize_patterns never lower-cases or rewrites patterns — they
// pass through trimmed, deduped and sorted, verbatim — so the Go builder
// must preserve "*.Inscope.Example" exactly as written.
func manifestInputGolden() ScopeManifestInput {
	return ScopeManifestInput{
		Handle:           "  SmokeProgram ",
		ProgramName:      "Stage 1 Phase A smoke scope (golden)",
		Sources:          []string{"platform-stage1-phaseA-smoke"},
		ScopeDomains:     []string{"*.Inscope.Example", "  api.inscope.example  ", "", "*.cloudflare.com"},
		DenyRules:        []DenyRule{{Kind: "exact_domain", Pattern: "excluded.inscope.example"}, {Kind: "exact_ip", Pattern: "10.0.0.5"}},
		MaxRPS:           5,
		GeneratedAt:      "2026-12-16T15:45:20Z",
		MandatoryHeaders: map[string]string{"X-Platform-Scope": "smoke"},
	}
}

func TestBuildCompiledScopeManifestNormalizesLikePython(t *testing.T) {
	m, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	// Handle is trimmed and lower-cased (scope.py __post_init__).
	if m.ProgramHandle != "smokeprogram" {
		t.Fatalf("program_handle = %q, want %q", m.ProgramHandle, "smokeprogram")
	}
	// Patterns: trimmed, deduped, sorted; case and native "*." verbatim.
	wantAllow := []string{"*.Inscope.Example", "*.cloudflare.com", "api.inscope.example"}
	if !slicesEqual(m.AllowPatterns, wantAllow) {
		t.Fatalf("allow_patterns = %v, want %v", m.AllowPatterns, wantAllow)
	}
	// Denylist wins; the IP deny rule has no manifest form (it stays enforced
	// by the egress proxy policy in front of the PEP).
	wantExclude := []string{"excluded.inscope.example"}
	if !slicesEqual(m.ExcludePatterns, wantExclude) {
		t.Fatalf("exclude_patterns = %v, want %v", m.ExcludePatterns, wantExclude)
	}
	if m.SchemaVersion != "1.0" || m.AuthMode != "keyless_public" {
		t.Fatalf("schema/auth = %q/%q, want 1.0/keyless_public", m.SchemaVersion, m.AuthMode)
	}
	if m.GeneratedAt != "2026-12-16T15:45:20Z" {
		t.Fatalf("generated_at = %q, want the pinned UTC value", m.GeneratedAt)
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestCompiledScopeManifestFloatRenderingMatchesPython(t *testing.T) {
	cases := map[float64]string{
		5:    "5.0",
		2.5:  "2.5",
		0.1:  "0.1",
		0:    "0.0",
		123:  "123.0",
		1e-4: "0.0001",
		1e-5: "1e-05",
		1e16: "1e+16",
		1e15: "1000000000000000.0",
	}
	for in, want := range cases {
		raw, err := canonicalJSON(map[string]any{"v": pyFloat(in)})
		if err != nil {
			t.Fatalf("pyFloat(%v): %v", in, err)
		}
		if got := string(raw); got != `{"v":`+want+`}` {
			t.Errorf("pyFloat(%v) rendered %s, want %s", in, got, want)
		}
	}
}

func TestBuildCompiledScopeManifestIsDeterministic(t *testing.T) {
	a, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	if a.ManifestSHA256 == "" || a.ManifestSHA256 != b.ManifestSHA256 {
		t.Fatalf("same input produced different hashes: %s vs %s", a.ManifestSHA256, b.ManifestSHA256)
	}
	changed := manifestInputGolden()
	changed.GeneratedAt = "2026-12-17T00:00:00Z"
	c, err := BuildCompiledScopeManifest(changed)
	if err != nil {
		t.Fatal(err)
	}
	if c.ManifestSHA256 == a.ManifestSHA256 {
		t.Fatal("a changed generated_at must change the hash (it is hashed content)")
	}
}

// runPythonScopeCheck invokes the vendored Python contract against a staged
// manifest: load(path, require_valid_hash=True) + instance integrity, prints
// the manifest_sha256. Skipped only when python3 is genuinely unavailable.
func runPythonScopeCheck(t *testing.T, manifestPath string) (string, error) {
	t.Helper()
	script := `
import sys, json
sys.path.insert(0, sys.argv[1])
from rhodawk.contracts.scope import CompiledScopeManifest
m = CompiledScopeManifest.load(sys.argv[2], require_valid_hash=True)
if not m.verify_integrity():
    raise SystemExit("reconstructed instance failed integrity (normalization is not stable)")
print(m.manifest_sha256)
`
	cmd := exec.Command("python3", "-I", "-c", script, pepGoldenManifestSource, manifestPath)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		if _, lookErr := exec.LookPath("python3"); lookErr != nil {
			t.Skip("python3 not available for the Go<->Python golden test")
		}
		return "", errors.New("python check failed: " + err.Error() + ": " + errBuf.String())
	}
	return strings.TrimSpace(out.String()), nil
}

func TestPEPManifestGoldenGoPythonHashEquality(t *testing.T) {
	m, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), PEPManifestFile)
	if err := WriteManifestFile(path, m); err != nil {
		t.Fatal(err)
	}
	// Go's own verifier (the same derivation Python's load() does) agrees.
	goSHA, err := VerifyManifestFile(path)
	if err != nil {
		t.Fatalf("Go verification of the staged manifest: %v", err)
	}
	if goSHA != m.ManifestSHA256 {
		t.Fatalf("Go re-derived hash %s != built %s", goSHA, m.ManifestSHA256)
	}
	// The real contract: the vendored Python loads it with the same hash,
	// byte-for-byte, with require_valid_hash=True.
	pySHA, err := runPythonScopeCheck(t, path)
	if err != nil {
		t.Fatalf("python CompiledScopeManifest.load rejected the Go manifest: %v", err)
	}
	if pySHA != m.ManifestSHA256 {
		t.Fatalf("python manifest_sha256 %s != go %s (canonical JSON is not byte-compatible)", pySHA, m.ManifestSHA256)
	}
}

func TestPEPManifestOneByteTamperFailsBothImplementations(t *testing.T) {
	m, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), PEPManifestFile)
	if err := WriteManifestFile(path, m); err != nil {
		t.Fatal(err)
	}
	// One byte: 'e' -> 'E' inside program_handle, BOOT->B00T style. Same
	// length, same JSON validity, different content.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(raw, []byte("smokeprogram"), []byte("smokEprogram"), 1)
	if bytes.Equal(tampered, raw) {
		t.Fatal("tamper did not change the file")
	}
	if err := os.WriteFile(path, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifestFile(path); err == nil {
		t.Fatal("Go verification accepted a 1-byte tampered manifest")
	} else if !strings.Contains(err.Error(), "manifest_sha256 mismatch") {
		t.Fatalf("tamper error should name the mismatch, got: %v", err)
	}
	// Python must refuse too (require_valid_hash=True raises ValueError).
	if _, err := runPythonScopeCheck(t, path); err == nil {
		t.Fatal("python load accepted a 1-byte tampered manifest")
	}
}

func TestVerifyManifestFileRefusesMissingHashField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nohash.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":"1.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifestFile(path); err == nil {
		t.Fatal("a manifest without manifest_sha256 must not verify")
	}
}

// TestStageTaskPEPManifestReuseStableHash: identical scope reuses the staged
// manifest (stable hash across execs), a changed scope regenerates, and a
// tampered staging is regenerated, never reused.
func TestStageTaskPEPManifestReuseStableHash(t *testing.T) {
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	sha1, err := b.stageTaskPEPManifest("42", []string{"xxx.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sha2, err := b.stageTaskPEPManifest("42", []string{"xxx.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sha1 != sha2 {
		t.Fatalf("unchanged scope regenerated the manifest: %s != %s", sha1, sha2)
	}
	manifestPath := filepath.Join(b.localPEPDir("42"), PEPManifestFile)
	fi, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("staged manifest mode = %v, want 0644 (container-readable)", fi.Mode().Perm())
	}
	sha3, err := b.stageTaskPEPManifest("42", []string{"yyy.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sha3 == sha1 {
		t.Fatal("a changed scope must regenerate the manifest (new hash)")
	}
	// A tampered staging is regenerated (fail closed, never reused).
	if err := os.WriteFile(manifestPath, []byte("{\"tampered\":true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sha4, err := b.stageTaskPEPManifest("42", []string{"yyy.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sha4 != sha3 {
		t.Fatalf("tampered staging was not regenerated: %s != %s", sha4, sha3)
	}
}
