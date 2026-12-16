// Package toolregistry enriches ARTEX's tool catalog (spec P0.3) with install,
// version, health, license, capability, operator-gating and resource-limit
// metadata, on top of the existing agent/toolcatalog. It does not replace the
// catalog: the catalog still owns each tool's description, schema and agent
// bindings; this package adds the operational envelope around execution.
package toolregistry

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Registry is a thin, DB-backed accessor for tool metadata.
type Registry struct{ db *db.DB }

// New returns a Registry over the given database.
func New(d *db.DB) *Registry { return &Registry{db: d} }

// CanAutoChain reports whether the agent may auto-invoke the tool. Unknown tools
// (no registry row) default to allowed, preserving existing behaviour; a DB
// error is treated as allowed so the registry can never silently wedge the
// agent. Operator-only / uninstalled / unavailable tools are refused.
func (r *Registry) CanAutoChain(key string) bool {
	if r == nil || r.db == nil {
		return true
	}
	m, err := r.db.GetToolRegistryMeta(key)
	if err != nil {
		return true
	}
	return m.CanAutoChain()
}

// ProbeResult is the outcome of a `<tool> --version`-style health probe.
type ProbeResult struct {
	Health    string
	Version   string
	Installed bool
}

// ClassifyProbe maps a probe's exit code, combined output and run error to a
// health state and detected version. It is pure so it can be unit-tested
// without executing anything:
//   - a run error (binary not found) => unavailable, not installed;
//   - exit code 0 => healthy, installed, version = ExtractVersion(output);
//   - a non-zero exit but produced output => degraded, installed;
//   - a non-zero exit with no output => unavailable, not installed.
func ClassifyProbe(exitCode int, output string, runErr error) ProbeResult {
	output = strings.TrimSpace(output)
	switch {
	case runErr != nil:
		return ProbeResult{Health: db.ToolHealthUnavailable, Installed: false}
	case exitCode == 0:
		return ProbeResult{Health: db.ToolHealthHealthy, Installed: true, Version: ExtractVersion(output)}
	case output != "":
		return ProbeResult{Health: db.ToolHealthDegraded, Installed: true, Version: ExtractVersion(output)}
	default:
		return ProbeResult{Health: db.ToolHealthUnavailable, Installed: false}
	}
}

// ExtractVersion pulls the first token that looks like a semantic version
// (digits with at least one dot, optional leading 'v') from probe output.
// Returns "" when none is found.
func ExtractVersion(output string) string {
	for _, f := range strings.FieldsFunc(output, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' ||
			r == '(' || r == ')' || r == '/' || r == '#' || r == ';'
	}) {
		v := strings.TrimPrefix(f, "v")
		if looksLikeVersion(v) {
			return v
		}
	}
	return ""
}

func looksLikeVersion(s string) bool {
	if s == "" {
		return false
	}
	dots, digits := 0, 0
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '.':
			dots++
		case r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			// allowed in suffixes like 1.2.3-rc1
		default:
			return false
		}
	}
	return dots >= 1 && digits >= 2
}

// RecordProbe persists a probe result for a tool.
func (r *Registry) RecordProbe(key string, p ProbeResult) error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.SetToolHealth(key, p.Health, p.Version, p.Installed)
}

// BuiltinDefault is the shipped registry metadata for a known tool: its license,
// whether it is operator-only (intrusive/exploit-capable, never auto-chained),
// its assessment activity class, and its capability tags.
type BuiltinDefault struct {
	Key           string
	License       string
	OperatorOnly  bool
	ActivityClass string
	Capabilities  []string
}

// BuiltinDefaults returns shipped metadata for the scanner binaries installed in
// ARTEX's images. It is applied by SeedBuiltinDefaults, which matches a Key
// against a tools-table row of the SAME key.
//
// IMPORTANT: these are scanner BINARY names (httpx, sqlmap, …). ARTEX's catalog
// tools are domain-tool names (agent/toolcatalog.go), and the scanners are run
// through shell tools rather than registered as catalog tools, so most of these
// keys have no matching row and SeedBuiltinDefaults skips them. Their metadata
// therefore takes effect only where a catalog/MCP tool of that exact key exists
// (e.g. an MCP server that exposes a "sqlmap" tool). The operator-only guarantee
// for shell-invoked intrusive binaries does NOT come from this seed: it is
// enforced by the assessment activity gate (intercept.AuthorizationGate +
// db.ActivityClassForCommandText classifying sqlmap/dalfox/ffuf/… as intrusive)
// and the intercept argv rules. The OperatorOnly flag here is a secondary layer
// for any such binary that is also surfaced as a first-class tool.
func BuiltinDefaults() []BuiltinDefault {
	return []BuiltinDefault{
		{"httpx", "MIT", false, db.ActivityPassive, []string{"http-probe", "fingerprint"}},
		{"subfinder", "MIT", false, db.ActivityPassive, []string{"subdomain-enum"}},
		{"katana", "MIT", false, db.ActivityActive, []string{"crawl"}},
		{"nuclei", "MIT", false, db.ActivityActive, []string{"template-scan"}},
		{"bbot", "GPL-3.0", false, db.ActivityActive, []string{"recon", "osint"}},
		{"nmap", "NPSL", false, db.ActivityActive, []string{"port-scan", "service-detect"}},
		{"retire", "Apache-2.0", false, db.ActivityPassive, []string{"js-vuln-scan"}},
		{"sqlmap", "GPL-2.0", true, db.ActivityIntrusive, []string{"sqli", "exploit"}},
		{"dalfox", "MIT", true, db.ActivityIntrusive, []string{"xss", "exploit"}},
		{"ffuf", "MIT", true, db.ActivityIntrusive, []string{"fuzz", "bruteforce"}},
	}
}

// SeedBuiltinDefaults applies BuiltinDefaults to any matching tool rows that
// still carry defaults, so a fresh install ships with correct licensing and
// operator gating for tools that ARE in the catalog under the same key. It never
// overrides values an operator has already set (non-empty license or already
// operator_only), and skips any key with no catalog row — which, as BuiltinDefaults
// documents, is most scanner-binary keys. This seed is not what gates
// shell-invoked intrusive binaries; the assessment activity gate and argv rules do.
func (r *Registry) SeedBuiltinDefaults() error {
	if r == nil || r.db == nil {
		return nil
	}
	for _, d := range BuiltinDefaults() {
		cur, err := r.db.GetToolRegistryMeta(d.Key)
		if err != nil {
			continue // tool not present in this build
		}
		if cur.License != "" || cur.OperatorOnly || cur.ActivityClass != "" {
			continue // operator or a prior seed already set it
		}
		cur.License = d.License
		cur.OperatorOnly = d.OperatorOnly
		cur.ActivityClass = d.ActivityClass
		cur.Capabilities = d.Capabilities
		if err := r.db.SetToolRegistryMeta(cur); err != nil {
			return err
		}
	}
	return nil
}
