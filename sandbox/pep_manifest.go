package sandbox

// CompiledScopeManifest — canonical Go builder for the PEP scope contract
// (PR3). The single source of truth for the manifest format is the vendored
// Python dataclass pep/rhodawk/contracts/scope.py; this file produces JSON
// that Python's CompiledScopeManifest.load(path, require_valid_hash=True)
// accepts with the SAME manifest_sha256, byte-for-byte:
//
//   - schema_version "1.0", handle trimmed and lower-cased;
//   - allow_patterns / exclude_patterns trimmed, deduped, sorted (native
//     "*." wildcards preserved verbatim — never stripped);
//   - the denylist always wins: any pattern in exclude_patterns is removed
//     from allow_patterns;
//   - generated_at is UTC "%Y-%m-%dT%H:%M:%SZ";
//   - manifest_sha256 is the SHA-256 of the canonical compact JSON of the
//     content with the hash field itself omitted — the exact bytes of
//     Python's json.dumps(payload, sort_keys=True, separators=(",", ":"),
//     ensure_ascii=False).encode("utf-8").
//
// Two canonical-JSON subtleties this file exists for:
//
//  1. Go's encoding/json renders float64(5) as "5" while Python renders
//     float(5.0) as "5.0" — one byte, a different hash. max_rps therefore
//     marshals through pyFloat, which reproduces Python's float repr.
//  2. Go escapes <, > and & by default and Python never does; every
//     canonical write in this file uses an encoder with SetEscapeHTML(false).
//     (Known, documented limit: Go always escapes U+2028/U+2029 where Python
//     does not — scope geometry for programs is ASCII, and the golden test
//     pins the bytes that matter.)
//
// Fail-closed contract: builders return errors instead of a manifest that
// would silently hash something else, and VerifyManifestFile re-derives the
// hash from the file content exactly like Python's load() does.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// PEPManifestSchemaVersion mirrors scope.py SCHEMA_VERSION.
const PEPManifestSchemaVersion = "1.0"

// defaultPEPManifestMaxRPS is scope.py's max_rps default (5.0).
const defaultPEPManifestMaxRPS = 5.0

// PEPManifestFile is the staged manifest file name inside a task's PEP dir.
const PEPManifestFile = "compiled_scope.json"

// pyFloat is a float64 that marshals the way Python's json module renders a
// float: integral values keep a trailing ".0", fixed notation for magnitudes
// Python keeps fixed (|v| >= 1e-4 and < 1e16), exponent form otherwise — the
// shortest round-tripping digits in every case, which both runtimes share.
type pyFloat float64

func (f pyFloat) MarshalJSON() ([]byte, error) {
	v := float64(f)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil, errors.New("pyFloat: NaN and Inf have no JSON form")
	}
	if v == 0 {
		if math.Signbit(v) {
			return []byte("-0.0"), nil
		}
		return []byte("0.0"), nil
	}
	if v == math.Trunc(v) && math.Abs(v) < 1e16 {
		return []byte(strconv.FormatInt(int64(v), 10) + ".0"), nil
	}
	a := math.Abs(v)
	if a >= 1e-4 && a < 1e16 {
		// Shortest fixed-form digits; matches Python repr for this range.
		return []byte(strconv.FormatFloat(v, 'f', -1, 64)), nil
	}
	return []byte(strconv.FormatFloat(v, 'g', -1, 64)), nil
}

// ScopeAssetMeta mirrors scope.py's ScopeAssetMeta dataclass (field names are
// the JSON keys; the struct order below is alphabetical, which is the sorted
// key order Python's sort_keys produces).
type ScopeAssetMeta struct {
	AssetIdentifier       string `json:"asset_identifier"`
	AssetType             string `json:"asset_type"`
	EligibleForBounty     bool   `json:"eligible_for_bounty"`
	EligibleForSubmission bool   `json:"eligible_for_submission"`
	Instruction           string `json:"instruction"`
	MaxSeverity           string `json:"max_severity"`
}

// CompiledScopeManifest is the Go counterpart of the Python contract. Only
// the builder and hash logic live here; the PEP consumes the staged file.
type CompiledScopeManifest struct {
	SchemaVersion    string            `json:"schema_version"`
	ProgramHandle    string            `json:"program_handle"`
	ProgramName      string            `json:"program_name"`
	AuthMode         string            `json:"auth_mode"`
	Sources          []string          `json:"sources"`
	AllowPatterns    []string          `json:"allow_patterns"`
	ExcludePatterns  []string          `json:"exclude_patterns"`
	ExcludedClasses  []string          `json:"excluded_classes"`
	MandatoryHeaders map[string]string `json:"mandatory_headers"`
	MaxRPS           float64           `json:"max_rps"`
	AssetsMetadata   []ScopeAssetMeta  `json:"assets_metadata"`
	DriftAudit       []map[string]any  `json:"drift_audit"`
	GeneratedAt      string            `json:"generated_at"`
	ManifestSHA256   string            `json:"manifest_sha256"`
}

// ScopeManifestInput is everything the builder needs. ScopeDomains carry the
// allow patterns verbatim ("*.cloudflare.com" keeps its apex-excluding
// semantics); only domain-shaped deny rules map into exclude_patterns — IP and
// CIDR block rules have no manifest pattern form and stay enforced by the
// egress proxy policy layered in front of the PEP.
type ScopeManifestInput struct {
	Handle           string
	ProgramName      string
	AuthMode         string
	Sources          []string
	ScopeDomains     []string
	DenyRules        []DenyRule
	ExcludedClasses  []string
	MandatoryHeaders map[string]string
	MaxRPS           float64
	AssetsMetadata   []ScopeAssetMeta
	DriftAudit       []map[string]any
	// GeneratedAt overrides the timestamp (tests); empty means now, UTC.
	GeneratedAt string
}

// normalizePatterns mirrors CompiledScopeManifest._normalize_patterns:
// trim, drop empties, dedupe (stable), sort. Wildcards pass through.
func normalizePatterns(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		pat := strings.TrimSpace(raw)
		if pat == "" {
			continue
		}
		if _, ok := seen[pat]; ok {
			continue
		}
		seen[pat] = struct{}{}
		out = append(out, pat)
	}
	sort.Strings(out)
	return out
}

// BuildCompiledScopeManifest compiles the canonical, self-verifying manifest.
func BuildCompiledScopeManifest(in ScopeManifestInput) (*CompiledScopeManifest, error) {
	handle := strings.ToLower(strings.TrimSpace(in.Handle))
	if handle == "" {
		return nil, errors.New("pep manifest: program handle is empty")
	}
	authMode := strings.TrimSpace(in.AuthMode)
	if authMode == "" {
		authMode = "keyless_public"
	}
	sources := make([]string, 0, len(in.Sources))
	for _, s := range in.Sources {
		sources = append(sources, s) // str(s) in Python: verbatim, never trimmed
	}
	allow := normalizePatterns(in.ScopeDomains)
	exclude := normalizePatterns(excludePatternsFromDenyRules(in.DenyRules))
	// Denylist always wins — never test what the program excluded.
	excluded := make(map[string]struct{}, len(exclude))
	for _, p := range exclude {
		excluded[p] = struct{}{}
	}
	allowFiltered := make([]string, 0, len(allow))
	for _, p := range allow {
		if _, hit := excluded[p]; hit {
			continue
		}
		allowFiltered = append(allowFiltered, p)
	}
	classes := make([]string, 0, len(in.ExcludedClasses))
	for _, c := range in.ExcludedClasses {
		c = strings.ToLower(strings.TrimSpace(c))
		if c != "" {
			classes = append(classes, c)
		}
	}
	sort.Strings(classes)
	headers := make(map[string]string, len(in.MandatoryHeaders))
	for k, v := range in.MandatoryHeaders {
		headers[k] = v
	}
	// Every list field stays non-nil so an empty value marshals as [] —
	// Python's dataclasses render empty lists as [], never null, and a null
	// would change both the hash and the reconstructed Python instance.
	assets := make([]ScopeAssetMeta, len(in.AssetsMetadata))
	copy(assets, in.AssetsMetadata)
	drift := make([]map[string]any, len(in.DriftAudit))
	copy(drift, in.DriftAudit)
	maxRPS := in.MaxRPS
	if maxRPS <= 0 {
		maxRPS = defaultPEPManifestMaxRPS
	}
	generatedAt := in.GeneratedAt
	if generatedAt == "" {
		generatedAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	m := &CompiledScopeManifest{
		SchemaVersion:    PEPManifestSchemaVersion,
		ProgramHandle:    handle,
		ProgramName:      in.ProgramName,
		AuthMode:         authMode,
		Sources:          sources,
		AllowPatterns:    allowFiltered,
		ExcludePatterns:  exclude,
		ExcludedClasses:  classes,
		MandatoryHeaders: headers,
		MaxRPS:           maxRPS,
		AssetsMetadata:   assets,
		DriftAudit:       drift,
		GeneratedAt:      generatedAt,
	}
	m.ManifestSHA256 = m.ContentSHA256()
	return m, nil
}

// excludePatternsFromDenyRules maps domain-shaped block rules into manifest
// exclude patterns. URL-shaped rules never reach the egress policy, and IP /
// CIDR rules have no manifest form: they stay enforced by the proxy policy
// layered in front of the PEP, so nothing here widens what may be reached.
func excludePatternsFromDenyRules(rules []DenyRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		switch r.Kind {
		case "exact_domain", "domain_suffix", "fuzzy_domain":
			out = append(out, r.Pattern)
		}
	}
	return out
}

// canonicalJSON renders v exactly like Python's
// json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False):
// compact, sorted keys at every level, no HTML escaping, UTF-8 bytes.
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// contentPayload is the manifest dict without manifest_sha256 — the exact
// payload Python hashes in compute_sha256().
func (m *CompiledScopeManifest) contentPayload() map[string]any {
	return map[string]any{
		"schema_version":    m.SchemaVersion,
		"program_handle":    m.ProgramHandle,
		"program_name":      m.ProgramName,
		"auth_mode":         m.AuthMode,
		"sources":           m.Sources,
		"allow_patterns":    m.AllowPatterns,
		"exclude_patterns":  m.ExcludePatterns,
		"excluded_classes":  m.ExcludedClasses,
		"mandatory_headers": m.MandatoryHeaders,
		"max_rps":           pyFloat(m.MaxRPS),
		"assets_metadata":   m.AssetsMetadata,
		"drift_audit":       m.DriftAudit,
		"generated_at":      m.GeneratedAt,
	}
}

// ContentSHA256 hashes the canonical JSON of the content (hash excluded).
func (m *CompiledScopeManifest) ContentSHA256() string {
	raw, err := canonicalJSON(m.contentPayload())
	if err != nil {
		return "" // the builder never feeds this a value that cannot marshal
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// MarshalCompact renders the full manifest (hash included) as the canonical
// compact JSON plus a trailing newline — the staged file format.
func (m *CompiledScopeManifest) MarshalCompact() ([]byte, error) {
	payload := m.contentPayload()
	payload["manifest_sha256"] = m.ManifestSHA256
	raw, err := canonicalJSON(payload)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// VerifyManifestFile re-derives manifest_sha256 from the file content exactly
// like Python's CompiledScopeManifest.load(path, require_valid_hash=True):
// the stored hash must equal the SHA-256 of the canonical JSON of the stored
// content minus the hash field. Numbers keep their literal bytes via
// json.Number, so "5.0" never silently becomes "5".
func VerifyManifestFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("pep manifest %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return "", fmt.Errorf("pep manifest %s is not valid JSON: %w", path, err)
	}
	stored, _ := doc["manifest_sha256"].(string)
	if stored == "" {
		return "", fmt.Errorf("pep manifest %s has no manifest_sha256", path)
	}
	delete(doc, "manifest_sha256")
	canonical, err := canonicalJSON(doc)
	if err != nil {
		return "", fmt.Errorf("pep manifest %s: %w", path, err)
	}
	sum := sha256.Sum256(canonical)
	expected := hex.EncodeToString(sum[:])
	if stored != expected {
		return "", fmt.Errorf(
			"pep manifest %s: manifest_sha256 mismatch — manifest was modified after compilation (expected %s..., file has %s...)",
			path, expected[:16], stored[:16])
	}
	return stored, nil
}

// WriteManifestFile writes the manifest atomically at path with mode 0644
// (container-readable: the PEP mounts it read-only and runs as 10003).
func WriteManifestFile(path string, m *CompiledScopeManifest) error {
	raw, err := m.MarshalCompact()
	if err != nil {
		return fmt.Errorf("marshal pep manifest: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
