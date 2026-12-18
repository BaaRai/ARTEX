// Package sourceintel provides deterministic, offline static extraction of web
// application source surfaces (routes, auth hints, and bounded secret-redacted
// dangerous sinks) for grey-box security assessments.
package sourceintel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SchemaVersion identifies the JSON document emitted and accepted by this package.
const SchemaVersion = "artex.source_surface.v1"

// AuthHint values classified on extracted routes.
const (
	AuthHintProtected = "protected"
	AuthHintPublic    = "public"
	AuthHintUnknown   = "unknown"
)

// Canonical sink kinds mapped to ARTEX risk areas.
const (
	SinkSQLi            = "sqli"
	SinkRCE             = "rce"
	SinkSSRF            = "ssrf"
	SinkPathTraversal   = "path_traversal"
	SinkDeserialization = "deserialization"
	SinkSSTI            = "ssti"
	SinkOpenRedirect    = "open_redirect"
	SinkXSS             = "xss"
	SinkHardcodedSecret = "hardcoded_secret"
)

// Default safety caps for static extraction and parsing.
const (
	DefaultMaxFiles        = 2000
	DefaultMaxFileBytes    = 512 * 1024
	DefaultMaxRoutes       = 500
	DefaultMaxSinks        = 200
	DefaultMaxSnippetRunes = 160
	MaxSurfaceJSONBytes    = 8 << 20
)

// ExtractOptions bounds static directory extraction.
type ExtractOptions struct {
	RepoName        string
	RootHint        string
	MaxFiles        int
	MaxFileBytes    int64
	MaxRoutes       int
	MaxSinks        int
	MaxSnippetRunes int
}

func (o ExtractOptions) withDefaults() ExtractOptions {
	if o.MaxFiles <= 0 {
		o.MaxFiles = DefaultMaxFiles
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxRoutes <= 0 {
		o.MaxRoutes = DefaultMaxRoutes
	}
	if o.MaxSinks <= 0 {
		o.MaxSinks = DefaultMaxSinks
	}
	if o.MaxSnippetRunes <= 0 {
		o.MaxSnippetRunes = DefaultMaxSnippetRunes
	}
	return o
}

// Surface is the versioned artex.source_surface.v1 document.
type Surface struct {
	Schema    string        `json:"schema"`
	RepoName  string        `json:"repo_name,omitempty"`
	RootHint  string        `json:"root_hint,omitempty"`
	Languages []string      `json:"languages,omitempty"`
	Routes    []SourceRoute `json:"routes,omitempty"`
	Sinks     []SourceSink  `json:"sinks,omitempty"`
	Stats     ExtractStats  `json:"stats"`
}

// SourceRoute is one statically discovered HTTP route handler.
type SourceRoute struct {
	Method    string   `json:"method"`
	Path      string   `json:"path"`
	File      string   `json:"file"`
	Line      int      `json:"line"`
	Handler   string   `json:"handler,omitempty"`
	AuthHint  string   `json:"auth_hint"`
	Params    []string `json:"params,omitempty"`
	RiskHints []string `json:"risk_hints,omitempty"`
}

// SourceSink is one statically discovered dangerous sink with bounded,
// secret-redacted context.
type SourceSink struct {
	Kind    string `json:"kind"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Symbol  string `json:"symbol,omitempty"`
	Snippet string `json:"snippet,omitempty"`
}

// ExtractStats tracks bounded scan progress and truncation.
type ExtractStats struct {
	FilesScanned     int  `json:"files_scanned"`
	FilesSkipped     int  `json:"files_skipped"`
	SymlinksRejected int  `json:"symlinks_rejected,omitempty"`
	RoutesTruncated  bool `json:"routes_truncated,omitempty"`
	SinksTruncated   bool `json:"sinks_truncated,omitempty"`
	FilesTruncated   bool `json:"files_truncated,omitempty"`
}

var (
	rePrivateKeyBlock = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	reAWSAccessKey    = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reGitHubToken     = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)
	reStripeKey       = regexp.MustCompile(`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b`)
	reSlackToken      = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	reGoogleAPIKey    = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	reJWTToken        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reAuthHeaderVal   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reURLCreds        = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)`)
	reSecretAssignVal = regexp.MustCompile(`(?i)(\b[a-z0-9_.-]*(?:secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret|db[_-]?pass(?:word)?|token)[a-z0-9_.-]*\b["']?\s*(?::=|=|:)\s*)(["'` + "`" + `])([^"'` + "`" + `\r\n]{4,})(["'` + "`" + `])`)
)

// RedactSecrets replaces matched credentials, tokens, private key headers, and
// secret literal assignments with [REDACTED] so raw secrets never enter facts
// or prompts.
func RedactSecrets(s string) string {
	if s == "" {
		return ""
	}
	out := rePrivateKeyBlock.ReplaceAllString(s, "[REDACTED]")
	out = reAWSAccessKey.ReplaceAllString(out, "[REDACTED]")
	out = reGitHubToken.ReplaceAllString(out, "[REDACTED]")
	out = reStripeKey.ReplaceAllString(out, "[REDACTED]")
	out = reSlackToken.ReplaceAllString(out, "[REDACTED]")
	out = reGoogleAPIKey.ReplaceAllString(out, "[REDACTED]")
	out = reJWTToken.ReplaceAllString(out, "[REDACTED]")
	out = reAuthHeaderVal.ReplaceAllString(out, "$1 [REDACTED]")
	out = reURLCreds.ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = reSecretAssignVal.ReplaceAllString(out, "${1}${2}[REDACTED]${4}")
	return out
}

// BoundSnippet redacts secrets, strips control characters, collapses
// whitespace, and bounds the snippet to maxRunes runes.
func BoundSnippet(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = DefaultMaxSnippetRunes
	}
	clean := RedactSecrets(s)
	var b strings.Builder
	b.Grow(len(clean))
	prevSpace := true
	for _, r := range clean {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	res := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(res) <= maxRunes {
		return res
	}
	runes := []rune(res)
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

// ValidSinkKind reports whether kind is a recognized canonical sink kind.
func ValidSinkKind(kind string) bool {
	switch kind {
	case SinkSQLi, SinkRCE, SinkSSRF, SinkPathTraversal, SinkDeserialization,
		SinkSSTI, SinkOpenRedirect, SinkXSS, SinkHardcodedSecret:
		return true
	default:
		return false
	}
}

// NormalizeSinkKind canonicalizes a sink kind string.
func NormalizeSinkKind(raw string) string {
	k := strings.ToLower(strings.TrimSpace(raw))
	switch k {
	case "sql_injection", "sqli":
		return SinkSQLi
	case "command_injection", "cmdi", "os_exec", "rce":
		return SinkRCE
	case "ssrf":
		return SinkSSRF
	case "lfi", "path_traversal", "directory_traversal":
		return SinkPathTraversal
	case "deserialization", "insecure_deserialization":
		return SinkDeserialization
	case "ssti", "template_injection":
		return SinkSSTI
	case "open_redirect", "redirect":
		return SinkOpenRedirect
	case "xss", "reflected_xss", "stored_xss", "dom_xss":
		return SinkXSS
	case "hardcoded_secret", "secret", "secrets", "credential":
		return SinkHardcodedSecret
	default:
		return k
	}
}

func normalizeAuthHint(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case AuthHintProtected:
		return AuthHintProtected
	case AuthHintPublic:
		return AuthHintPublic
	default:
		return AuthHintUnknown
	}
}

func normalizeHTTPMethod(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	switch m {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "ANY":
		return m
	case "ALL", "MATCH", "REQUEST", "":
		return "ANY"
	default:
		return "ANY"
	}
}

func normalizeRoutePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/"
	}
	// Strip query string or fragment if someone passed a route template with one.
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	// Collapse duplicate slashes while preserving route parameter syntax.
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	if p == "" {
		return "/"
	}
	return p
}

func normalizeRelFile(raw string) string {
	f := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	f = strings.TrimPrefix(f, "./")
	if f == "" {
		return ""
	}
	cleaned := path.Clean(f)
	if cleaned == "." || cleaned == "/" {
		return ""
	}
	return cleaned
}

func dedupeSortedStrings(in []string, lower bool) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		v := strings.TrimSpace(s)
		if lower {
			v = strings.ToLower(v)
		}
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

// Normalize canonicalizes, redacts, deduplicates, sorts, and bounds the Surface
// deterministically in place.
func (s *Surface) Normalize(maxRoutes, maxSinks, maxSnippetRunes int) {
	if s == nil {
		return
	}
	if maxRoutes <= 0 {
		maxRoutes = DefaultMaxRoutes
	}
	if maxSinks <= 0 {
		maxSinks = DefaultMaxSinks
	}
	if maxSnippetRunes <= 0 {
		maxSnippetRunes = DefaultMaxSnippetRunes
	}
	if strings.TrimSpace(s.Schema) == "" {
		s.Schema = SchemaVersion
	}
	s.RepoName = strings.TrimSpace(s.RepoName)
	s.RootHint = strings.TrimSpace(s.RootHint)
	s.Languages = dedupeSortedStrings(s.Languages, true)

	type routeKey struct {
		method, path, file string
		line               int
	}
	seenRoutes := make(map[routeKey]int, len(s.Routes))
	routes := make([]SourceRoute, 0, len(s.Routes))
	for _, r := range s.Routes {
		method := normalizeHTTPMethod(r.Method)
		rpath := normalizeRoutePath(r.Path)
		file := normalizeRelFile(r.File)
		line := r.Line
		if line < 0 {
			line = 0
		}
		nr := SourceRoute{
			Method:    method,
			Path:      rpath,
			File:      file,
			Line:      line,
			Handler:   BoundSnippet(r.Handler, 80),
			AuthHint:  normalizeAuthHint(r.AuthHint),
			Params:    dedupeSortedStrings(r.Params, false),
			RiskHints: dedupeSortedStrings(r.RiskHints, true),
		}
		k := routeKey{method: nr.Method, path: nr.Path, file: nr.File, line: nr.Line}
		if idx, dup := seenRoutes[k]; dup {
			if routes[idx].Handler == "" && nr.Handler != "" {
				routes[idx].Handler = nr.Handler
			}
			if routes[idx].AuthHint == AuthHintUnknown && nr.AuthHint != AuthHintUnknown {
				routes[idx].AuthHint = nr.AuthHint
			}
			routes[idx].Params = dedupeSortedStrings(append(routes[idx].Params, nr.Params...), false)
			routes[idx].RiskHints = dedupeSortedStrings(append(routes[idx].RiskHints, nr.RiskHints...), true)
			continue
		}
		seenRoutes[k] = len(routes)
		routes = append(routes, nr)
	}
	sort.Slice(routes, func(i, j int) bool {
		a, b := routes[i], routes[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Handler < b.Handler
	})
	if len(routes) > maxRoutes {
		routes = routes[:maxRoutes]
		s.Stats.RoutesTruncated = true
	}
	s.Routes = routes

	type sinkKey struct {
		kind, file, symbol string
		line               int
	}
	seenSinks := make(map[sinkKey]struct{}, len(s.Sinks))
	sinks := make([]SourceSink, 0, len(s.Sinks))
	for _, sk := range s.Sinks {
		kind := NormalizeSinkKind(sk.Kind)
		if !ValidSinkKind(kind) {
			continue
		}
		file := normalizeRelFile(sk.File)
		line := sk.Line
		if line < 0 {
			line = 0
		}
		sym := BoundSnippet(sk.Symbol, 80)
		snip := BoundSnippet(sk.Snippet, maxSnippetRunes)
		k := sinkKey{kind: kind, file: file, symbol: sym, line: line}
		if _, dup := seenSinks[k]; dup {
			continue
		}
		seenSinks[k] = struct{}{}
		sinks = append(sinks, SourceSink{
			Kind:    kind,
			File:    file,
			Line:    line,
			Symbol:  sym,
			Snippet: snip,
		})
	}
	sort.Slice(sinks, func(i, j int) bool {
		a, b := sinks[i], sinks[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Symbol != b.Symbol {
			return a.Symbol < b.Symbol
		}
		return a.Snippet < b.Snippet
	})
	if len(sinks) > maxSinks {
		sinks = sinks[:maxSinks]
		s.Stats.SinksTruncated = true
	}
	s.Sinks = sinks
}

// SurfaceHash returns a deterministic SHA-256 hex digest of the canonical
// normalized routes and sinks for idempotent re-ingestion.
func (s *Surface) SurfaceHash() string {
	if s == nil {
		return ""
	}
	cp := *s
	cp.Routes = append([]SourceRoute(nil), s.Routes...)
	cp.Sinks = append([]SourceSink(nil), s.Sinks...)
	cp.Normalize(DefaultMaxRoutes, DefaultMaxSinks, DefaultMaxSnippetRunes)

	h := sha256.New()
	fmt.Fprintf(h, "schema=%s\n", cp.Schema)
	for _, r := range cp.Routes {
		fmt.Fprintf(h, "R\x00%s\x00%s\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s\n",
			r.Method, r.Path, r.File, r.Line, r.Handler, r.AuthHint,
			strings.Join(r.Params, ","), strings.Join(r.RiskHints, ","))
	}
	for _, sk := range cp.Sinks {
		fmt.Fprintf(h, "S\x00%s\x00%s\x00%d\x00%s\x00%s\n",
			sk.Kind, sk.File, sk.Line, sk.Symbol, sk.Snippet)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ParseSurfaceJSON parses, validates, redacts, and normalizes an
// artex.source_surface.v1 JSON document.
func ParseSurfaceJSON(raw []byte) (*Surface, error) {
	if len(raw) == 0 {
		return nil, errors.New("source surface JSON is empty")
	}
	if len(raw) > MaxSurfaceJSONBytes {
		return nil, fmt.Errorf("source surface JSON exceeds %d byte cap", MaxSurfaceJSONBytes)
	}
	var surf Surface
	if err := json.Unmarshal(raw, &surf); err != nil {
		return nil, fmt.Errorf("parse source surface JSON: %w", err)
	}
	if surf.Schema != SchemaVersion {
		return nil, fmt.Errorf("unsupported source surface schema %q (want %s)", surf.Schema, SchemaVersion)
	}
	surf.Normalize(DefaultMaxRoutes, DefaultMaxSinks, DefaultMaxSnippetRunes)
	return &surf, nil
}
