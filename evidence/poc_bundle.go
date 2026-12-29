package evidence

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sourceintel"
	"github.com/andybalholm/brotli"
)

const (
	// PoCBundleSchema identifies the versioned JSON schema of compiled PoC bundles.
	PoCBundleSchema = "artex.poc_bundle.v1"

	// PoCCompletenessExecutable means the bundle has at least one replayable
	// HTTP step, concrete baseline assertions, and no missing external secrets.
	PoCCompletenessExecutable = "executable"
	// PoCCompletenessPartial means the bundle has bound HTTP steps, but requires
	// operator-supplied credentials, has weak assertions, or truncated bodies.
	PoCCompletenessPartial = "partial"
	// PoCCompletenessNarrativeOnly means the finding has no replayable bound HTTP
	// traffic snapshots.
	PoCCompletenessNarrativeOnly = "narrative_only"

	// Deterministic replay verdicts shared by repro.py and POST /verify-replay.
	PoCVerdictReproduced    = "reproduced"
	PoCVerdictNotReproduced = "not_reproduced"
	PoCVerdictInconclusive  = "inconclusive"

	// PoCMaxSteps bounds the number of HTTP replay steps included in one bundle.
	PoCMaxSteps = 16
	// PoCMaxBodyBytes caps request and decoded response reads per step (256 KiB).
	PoCMaxBodyBytes = 256 << 10

	pocMaxMarkers     = 4
	pocMinMarkerRunes = 6
	pocMaxMarkerRunes = 80
)

// PoCBundle is a secret-safe, self-contained, proof-carrying reproduction spec
// compiled deterministically from a finding and its bound traffic snapshots.
type PoCBundle struct {
	Schema       string     `json:"schema"`
	FindingID    int64      `json:"finding_id"`
	Title        string     `json:"title"`
	VulnClass    string     `json:"vuln_class,omitempty"`
	Severity     string     `json:"severity"`
	ProofBasis   string     `json:"proof_basis,omitempty"`
	GeneratedAt  time.Time  `json:"generated_at"`
	Completeness string     `json:"completeness"`
	TargetOrigin string     `json:"target_origin,omitempty"`
	Warnings     []string   `json:"warnings,omitempty"`
	Parameters   []PoCParam `json:"parameters,omitempty"`
	Steps        []PoCStep  `json:"steps"`
}

// PoCParam describes one parameterized secret or credential placeholder
// referenced in Steps as {{NAME}}. Raw secret values are never stored here.
type PoCParam struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"` // header | cookie | query | body_field | path | token
	HeaderName  string `json:"header_name,omitempty"`
	FieldName   string `json:"field_name,omitempty"`
	Scheme      string `json:"scheme,omitempty"`
	Required    bool   `json:"required"`
	Description string `json:"description"`
	StepIndices []int  `json:"step_indices,omitempty"`
}

// PoCHeader is a sanitized HTTP request header entry.
type PoCHeader struct {
	Name          string `json:"name"`
	Value         string `json:"value"`
	Parameterized bool   `json:"parameterized,omitempty"`
	ParamName     string `json:"param_name,omitempty"`
}

// PoCAssertion captures deterministic, secret-free checks derived from the
// recorded response snapshot.
type PoCAssertion struct {
	StatusCode        int      `json:"status_code,omitempty"`
	ContentTypePrefix string   `json:"content_type_prefix,omitempty"`
	LocationPrefix    string   `json:"location_prefix,omitempty"`
	BodyContains      []string `json:"body_contains,omitempty"`
	BodyNotContains   []string `json:"body_not_contains,omitempty"`
	MinResponseBytes  int      `json:"min_response_bytes,omitempty"`
	BaselineBodyBytes int      `json:"baseline_body_bytes,omitempty"`
	MaxBodyDeltaRatio float64  `json:"max_body_delta_ratio,omitempty"`
}

// PoCStep is one ordered, replayable HTTP step derived from a bound snapshot.
type PoCStep struct {
	Index           int          `json:"index"`
	BindingID       int64        `json:"binding_id"`
	SourceTrafficID string       `json:"source_traffic_id,omitempty"`
	Role            string       `json:"role"`
	Note            string       `json:"note,omitempty"`
	Method          string       `json:"method"`
	Scheme          string       `json:"scheme"`
	Host            string       `json:"host"`
	Port            int          `json:"port,omitempty"`
	Path            string       `json:"path"`
	RawTarget       string       `json:"raw_target"`
	Headers         []PoCHeader  `json:"headers,omitempty"`
	BodyText        string       `json:"body_text,omitempty"`
	BodyBase64      string       `json:"body_base64,omitempty"`
	BodyTruncated   bool         `json:"body_truncated,omitempty"`
	ContentType     string       `json:"content_type,omitempty"`
	Mutating        bool         `json:"mutating"`
	Expected        PoCAssertion `json:"expected"`
}

// ObservedHTTPResponse is the normalized outcome of replaying one PoCStep.
type ObservedHTTPResponse struct {
	StatusCode  int
	ContentType string
	Location    string
	Body        []byte
	LatencyMS   int64
	Error       string
}

// StepEvalResult is the secret-free deterministic evaluation of one replayed step.
type StepEvalResult struct {
	Index                   int      `json:"index"`
	BindingID               int64    `json:"binding_id"`
	Role                    string   `json:"role"`
	Method                  string   `json:"method"`
	Path                    string   `json:"path"`
	Passed                  bool     `json:"passed"`
	LatencyMS               int64    `json:"latency_ms"`
	ExpectedStatus          int      `json:"expected_status,omitempty"`
	ObservedStatus          int      `json:"observed_status,omitempty"`
	ExpectedContentType     string   `json:"expected_content_type,omitempty"`
	ObservedContentType     string   `json:"observed_content_type,omitempty"`
	ExpectedLocationPrefix  string   `json:"expected_location_prefix,omitempty"`
	ObservedLocationMatched *bool    `json:"observed_location_matched,omitempty"`
	MatchedMarkers          []string `json:"matched_markers,omitempty"`
	MissingMarkers          []string `json:"missing_markers,omitempty"`
	ForbiddenMarkersFound   []string `json:"forbidden_markers_found,omitempty"`
	ExpectedMinBytes        int      `json:"expected_min_bytes,omitempty"`
	ObservedBytes           int      `json:"observed_bytes"`
	FailureReasons          []string `json:"failure_reasons,omitempty"`
	Error                   string   `json:"error,omitempty"`
}

// MarshalPoCBundleJSON encodes b as deterministic, readable JSON without HTML
// escaping (so reflected HTML/XSS markers stay verbatim in poc.json).
func MarshalPoCBundleJSON(b *PoCBundle) ([]byte, error) {
	if b == nil {
		return nil, errors.New("nil poc bundle")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeHTTPBody decodes a single HTTP Content-Encoding layer (identity, none,
// gzip, deflate/zlib, or br) with a strict decoded byte cap to guard against
// decompression bombs.
func DecodeHTTPBody(contentEncoding string, r io.Reader, limit int) (out []byte, truncated bool, err error) {
	if limit <= 0 {
		limit = PoCMaxBodyBytes
	}
	coding := ""
	for part := range strings.SplitSeq(contentEncoding, ",") {
		switch v := strings.ToLower(strings.TrimSpace(part)); v {
		case "", "identity", "none":
		case "gzip", "deflate", "br":
			if coding != "" {
				return nil, false, errors.New("unsupported stacked content-encoding")
			}
			coding = v
		default:
			return nil, false, fmt.Errorf("unsupported content-encoding %q", v)
		}
	}
	br := bufio.NewReader(r)
	start, peekErr := br.Peek(2)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
		return nil, false, peekErr
	}
	var zr io.Reader = br
	var closer io.Closer
	switch {
	case coding == "" || len(start) == 0:
	case coding == "gzip":
		gr, gerr := gzip.NewReader(br)
		if gerr != nil {
			return nil, false, fmt.Errorf("gzip body: %w", gerr)
		}
		zr, closer = gr, gr
	case coding == "br":
		zr = brotli.NewReader(br)
	case len(start) == 2 && start[0]&0x0f == 8 && start[0]>>4 <= 7 && (uint(start[0])<<8|uint(start[1]))%31 == 0:
		zlr, zerr := zlib.NewReader(br)
		if zerr != nil {
			return nil, false, fmt.Errorf("deflate body: %w", zerr)
		}
		zr, closer = zlr, zlr
	default:
		fr := flate.NewReader(br)
		zr, closer = fr, fr
	}
	if closer != nil {
		defer closer.Close()
	}
	out, err = io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	if err != nil {
		if coding != "" {
			return nil, false, fmt.Errorf("%s body: %w", coding, err)
		}
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// BuildPoCBundle compiles a secret-safe, executable PoC bundle from finding f
// and its bound traffic snapshots in store.
func BuildPoCBundle(f *db.DBFinding, store *Store, now time.Time) (*PoCBundle, error) {
	if f == nil {
		return nil, errors.New("finding is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	title := strings.TrimSpace(f.Name)
	if title == "" {
		title = strings.TrimSpace(f.VulnClass)
	}
	if title == "" {
		title = fmt.Sprintf("Finding #%d", f.ID)
	}
	sev := db.NormalizeSeverity(f.Severity)
	if sev == "" {
		sev = "info"
	}

	b := &PoCBundle{
		Schema:      PoCBundleSchema,
		FindingID:   f.ID,
		Title:       redactText(title),
		VulnClass:   strings.TrimSpace(f.VulnClass),
		Severity:    sev,
		ProofBasis:  buildProofBasis(f),
		GeneratedAt: now,
		Steps:       []PoCStep{},
	}

	if len(f.TrafficBindings) == 0 {
		b.Completeness = PoCCompletenessNarrativeOnly
		b.Warnings = []string{"no_bound_traffic"}
		return b, nil
	}

	warnings := newWarningSet()
	params := newParamRegistry()

	// Sort bindings stably so baseline/control steps come before proof,
	// verification, and supporting steps, preserving order within each role.
	ordered := slices.Clone(f.TrafficBindings)
	sort.SliceStable(ordered, func(i, j int) bool {
		return roleOrder(ordered[i].Role) < roleOrder(ordered[j].Role)
	})

	type rawBindingData struct {
		binding     db.FindingTrafficBinding
		parsedURL   *url.URL
		method      string
		reqHeaders  []rawHeader
		respHeaders []rawHeader
		reqBody     []byte
		reqTrunc    bool
		respBody    []byte
		respBinary  bool
		respText    string
		respStatus  int
		respCT      string
	}

	var prepared []rawBindingData
	var baselineTexts []string

	for _, binding := range ordered {
		snap := binding.Snapshot
		ctLower := strings.ToLower(strings.TrimSpace(snap.ContentType))
		if ctLower == "websocket" || strings.Contains(ctLower, "text/event-stream") {
			warnings.add("skipped_stream_binding")
			continue
		}
		u, err := url.Parse(strings.TrimSpace(snap.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Hostname()) == "" {
			warnings.add("skipped_non_http_binding")
			continue
		}
		if len(prepared) >= PoCMaxSteps {
			warnings.add("steps_truncated")
			break
		}

		reqLine, reqHeaders := parseRawHead(snap.ReqHead)
		_, respHeaders := parseRawHead(snap.RespHead)

		method := strings.ToUpper(strings.TrimSpace(snap.Method))
		if method == "" {
			if parts := strings.Fields(reqLine); len(parts) > 0 {
				method = strings.ToUpper(parts[0])
			}
		}
		if method == "" {
			method = "GET"
		}

		reqBody, reqTrunc, err := readSnapshotBodyBounded(store, snap, "request", "", PoCMaxBodyBytes)
		if err != nil {
			return nil, fmt.Errorf("read request body for binding %d: %w", binding.ID, err)
		}
		respCE := firstHeaderValue(respHeaders, "content-encoding")
		respBody, _, respErr := readSnapshotBodyBounded(store, snap, "response", respCE, PoCMaxBodyBytes)
		if respErr != nil {
			// If storage itself failed (e.g. corrupt blob), fail closed.
			// If only response Content-Encoding failed to decode, continue with
			// header/status assertions and surface a warning.
			if isBlobStorageError(respErr) {
				return nil, fmt.Errorf("read response body for binding %d: %w", binding.ID, respErr)
			}
			warnings.add("response_decode_failed")
			respBody = nil
		}

		respBinary := len(respBody) > 0 && (bytes.IndexByte(respBody, 0) >= 0 || !utf8.Valid(respBody))
		respText := ""
		if !respBinary && len(respBody) > 0 {
			respText = string(respBody)
		}
		respStatus := db.ResponseStatus(snap.Status, snap.RespHead)
		respCT := normalizeContentType(firstHeaderValue(respHeaders, "content-type"))
		if respCT == "" && strings.TrimSpace(snap.RespHead) == "" && len(respBody) > 0 {
			respCT = normalizeContentType(snap.ContentType)
		}

		if strings.EqualFold(binding.Role, "baseline") && respText != "" {
			baselineTexts = append(baselineTexts, respText)
		}

		prepared = append(prepared, rawBindingData{
			binding:     binding,
			parsedURL:   u,
			method:      method,
			reqHeaders:  reqHeaders,
			respHeaders: respHeaders,
			reqBody:     reqBody,
			reqTrunc:    reqTrunc,
			respBody:    respBody,
			respBinary:  respBinary,
			respText:    respText,
			respStatus:  respStatus,
			respCT:      respCT,
		})
	}

	if len(prepared) == 0 {
		b.Completeness = PoCCompletenessNarrativeOnly
		warnings.add("no_bound_traffic")
		b.Warnings = warnings.list()
		return b, nil
	}

	findingQuotes := extractFindingCandidateQuotes(f)

	anyMutating := false
	anyBodyTruncated := false
	anyStrongProof := false
	hasProofRole := false
	primaryOrigin := ""

	for idx, item := range prepared {
		u := item.parsedURL
		scheme := strings.ToLower(u.Scheme)
		host := u.Hostname()
		port := parsePortOrDefault(scheme, u.Port())

		if u.User != nil {
			warnings.add("url_userinfo_stripped")
		}

		// Sanitize path segments and raw query preserving non-secret payload encoding.
		sanitizedPath, pathParamHit := sanitizeURLPathAndQuery(u, idx, params)
		if pathParamHit {
			warnings.add("credentials_parameterized")
		}

		origin := formatOrigin(scheme, host, port)
		rawTarget := origin + sanitizedPath

		// Sanitize headers, skipping hop-by-hop headers and parameterizing credentials.
		headers, reqCT, headerParamHit := sanitizeRequestHeaders(item.reqHeaders, idx, params)
		if headerParamHit {
			warnings.add("credentials_parameterized")
		}

		// Sanitize request body.
		var bodyText, bodyB64 string
		if item.reqTrunc {
			anyBodyTruncated = true
			warnings.add("request_body_truncated")
		}
		if len(item.reqBody) > 0 {
			if bytes.IndexByte(item.reqBody, 0) >= 0 || !utf8.Valid(item.reqBody) {
				bodyB64 = base64.StdEncoding.EncodeToString(item.reqBody)
				warnings.add("binary_body_base64")
			} else {
				var bodyParamHit bool
				bodyText, bodyParamHit = sanitizeRequestBody(string(item.reqBody), reqCT, idx, params)
				if bodyParamHit {
					warnings.add("credentials_parameterized")
				}
			}
		}

		mutating := !isSafeHTTPMethod(item.method)
		if mutating {
			anyMutating = true
			warnings.add("non_idempotent_method")
		}

		// Build deterministic assertions from recorded response.
		isBaseline := strings.EqualFold(item.binding.Role, "baseline")
		var contrastBodies []string
		if !isBaseline {
			contrastBodies = baselineTexts
		}
		expected := buildAssertion(item.respStatus, item.respCT, item.respHeaders, item.respBody, item.respText, item.respBinary, u, findingQuotes, contrastBodies)

		role := strings.ToLower(strings.TrimSpace(item.binding.Role))
		if role == "" {
			role = "supporting"
		}
		if role == "proof" || role == "verification" {
			hasProofRole = true
			if primaryOrigin == "" {
				primaryOrigin = origin
			}
			if isStrongAssertion(expected) {
				anyStrongProof = true
			}
		}

		step := PoCStep{
			Index:           idx,
			BindingID:       item.binding.ID,
			SourceTrafficID: item.binding.Snapshot.SourceTrafficID,
			Role:            role,
			Note:            redactText(truncateRunes(strings.TrimSpace(item.binding.Note), 200)),
			Method:          item.method,
			Scheme:          scheme,
			Host:            host,
			Port:            port,
			Path:            sanitizedPath,
			RawTarget:       rawTarget,
			Headers:         headers,
			BodyText:        bodyText,
			BodyBase64:      bodyB64,
			BodyTruncated:   item.reqTrunc,
			ContentType:     reqCT,
			Mutating:        mutating,
			Expected:        expected,
		}
		b.Steps = append(b.Steps, step)
	}

	if primaryOrigin == "" && len(b.Steps) > 0 {
		primaryOrigin = formatOrigin(b.Steps[0].Scheme, b.Steps[0].Host, b.Steps[0].Port)
	}
	b.TargetOrigin = primaryOrigin
	b.Parameters = params.list()

	// If no explicit proof/verification step existed, evaluate assertion strength
	// over all steps so supporting-only bundles can still classify cleanly.
	if !hasProofRole {
		for _, s := range b.Steps {
			if isStrongAssertion(s.Expected) {
				anyStrongProof = true
				break
			}
		}
	}

	switch {
	case len(b.Parameters) > 0:
		b.Completeness = PoCCompletenessPartial
	case !anyStrongProof:
		warnings.add("weak_assertions")
		b.Completeness = PoCCompletenessPartial
	case anyBodyTruncated:
		b.Completeness = PoCCompletenessPartial
	default:
		b.Completeness = PoCCompletenessExecutable
	}

	_ = anyMutating
	b.Warnings = warnings.list()
	return b, nil
}

// EvaluatePoCStep checks one live HTTP replay response against step.Expected.
func EvaluatePoCStep(step PoCStep, obs ObservedHTTPResponse) StepEvalResult {
	res := StepEvalResult{
		Index:                  step.Index,
		BindingID:              step.BindingID,
		Role:                   step.Role,
		Method:                 step.Method,
		Path:                   step.Path,
		LatencyMS:              obs.LatencyMS,
		ExpectedStatus:         step.Expected.StatusCode,
		ObservedStatus:         obs.StatusCode,
		ExpectedContentType:    step.Expected.ContentTypePrefix,
		ObservedContentType:    normalizeContentType(obs.ContentType),
		ExpectedLocationPrefix: step.Expected.LocationPrefix,
		ExpectedMinBytes:       step.Expected.MinResponseBytes,
		ObservedBytes:          len(obs.Body),
	}

	if strings.TrimSpace(obs.Error) != "" {
		res.Error = redactText(truncateRunes(obs.Error, 300))
		res.Passed = false
		res.FailureReasons = []string{"transport_error"}
		return res
	}

	passed := true

	if step.Expected.StatusCode > 0 && obs.StatusCode != step.Expected.StatusCode {
		passed = false
		res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("status %d != expected %d", obs.StatusCode, step.Expected.StatusCode))
	}

	if step.Expected.ContentTypePrefix != "" {
		obsCT := normalizeContentType(obs.ContentType)
		if obsCT != step.Expected.ContentTypePrefix && !strings.HasPrefix(obsCT, step.Expected.ContentTypePrefix) {
			passed = false
			res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("content_type %q != expected %q", obsCT, step.Expected.ContentTypePrefix))
		}
	}

	if step.Expected.LocationPrefix != "" {
		loc := strings.TrimSpace(obs.Location)
		matched := loc != "" && strings.HasPrefix(loc, step.Expected.LocationPrefix)
		res.ObservedLocationMatched = &matched
		if !matched {
			passed = false
			res.FailureReasons = append(res.FailureReasons, "location header did not match expected prefix")
		}
	}

	if step.Expected.MinResponseBytes > 0 && len(obs.Body) < step.Expected.MinResponseBytes {
		passed = false
		res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("response size %d < min %d", len(obs.Body), step.Expected.MinResponseBytes))
	}

	bodyStr := string(obs.Body)
	for _, marker := range step.Expected.BodyContains {
		if strings.Contains(bodyStr, marker) {
			res.MatchedMarkers = append(res.MatchedMarkers, marker)
		} else {
			res.MissingMarkers = append(res.MissingMarkers, marker)
			passed = false
		}
	}
	if len(res.MissingMarkers) > 0 {
		res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("missing %d expected body marker(s)", len(res.MissingMarkers)))
	}

	for _, forbidden := range step.Expected.BodyNotContains {
		if strings.Contains(bodyStr, forbidden) {
			res.ForbiddenMarkersFound = append(res.ForbiddenMarkersFound, forbidden)
			passed = false
		}
	}
	if len(res.ForbiddenMarkersFound) > 0 {
		res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("matched %d forbidden body marker(s)", len(res.ForbiddenMarkersFound)))
	}

	res.Passed = passed
	return res
}

// EvaluatePoCVerdict aggregates per-step replay outcomes into a single verdict:
// "reproduced", "not_reproduced", or "inconclusive".
func EvaluatePoCVerdict(bundle *PoCBundle, results []StepEvalResult) (verdict string, summary string) {
	if bundle == nil || len(bundle.Steps) == 0 || len(results) == 0 {
		return PoCVerdictInconclusive, "no replayable steps were executed"
	}

	for _, r := range results {
		if r.Error != "" {
			return PoCVerdictInconclusive, fmt.Sprintf("step %d (%s %s) encountered a transport error", r.Index, r.Method, r.Path)
		}
	}

	hasProof := false
	for _, r := range results {
		if r.Role == "proof" || r.Role == "verification" {
			hasProof = true
			break
		}
	}

	proofTotal, proofPassed := 0, 0
	baselineTotal, baselineFailed := 0, 0
	unexpectedGatewayError := false

	for _, r := range results {
		isProof := (!hasProof) || r.Role == "proof" || r.Role == "verification"
		if isProof {
			proofTotal++
			if r.Passed {
				proofPassed++
			} else if isUnexpectedAvailabilityStatus(r.ExpectedStatus, r.ObservedStatus) {
				unexpectedGatewayError = true
			}
		} else if r.Role == "baseline" {
			baselineTotal++
			if !r.Passed {
				baselineFailed++
			}
		}
	}

	if proofTotal > 0 && proofPassed == proofTotal {
		return PoCVerdictReproduced, fmt.Sprintf("all %d proof step(s) matched recorded vulnerability assertions", proofTotal)
	}
	if unexpectedGatewayError {
		return PoCVerdictInconclusive, "target returned an unexpected availability or rate-limit status (429/502/503/504)"
	}
	if baselineTotal > 0 && baselineFailed > 0 {
		return PoCVerdictInconclusive, fmt.Sprintf("%d of %d baseline control step(s) also failed; environment or authentication state may have changed", baselineFailed, baselineTotal)
	}
	return PoCVerdictNotReproduced, fmt.Sprintf("%d of %d proof step(s) no longer matched vulnerability assertions", proofTotal-proofPassed, proofTotal)
}

func isUnexpectedAvailabilityStatus(expected, observed int) bool {
	if observed == expected {
		return false
	}
	switch observed {
	case 429, 502, 503, 504:
		return true
	}
	return false
}

// ---------- Python 3 standalone repro script renderer ----------

// RenderReproPython generates a standalone, stdlib-only Python 3 script that
// deterministically replays the bundle and exits 0 (reproduced), 1 (not
// reproduced / fix verified), or 2 (inconclusive / error / missing credential).
// All bundle data is embedded as pure base64 ASCII and decoded via
// json.loads(base64.b64decode(...)) so untrusted HTTP payloads can never inject
// Python syntax.
func RenderReproPython(b *PoCBundle) string {
	if b == nil {
		b = &PoCBundle{
			Schema:       PoCBundleSchema,
			Completeness: PoCCompletenessNarrativeOnly,
			Steps:        []PoCStep{},
		}
	}
	rawJSON, err := MarshalPoCBundleJSON(b)
	if err != nil {
		rawJSON = []byte(`{"schema":"artex.poc_bundle.v1","completeness":"narrative_only","steps":[]}`)
	}
	b64 := base64.StdEncoding.EncodeToString(rawJSON)

	var out strings.Builder
	out.WriteString("#!/usr/bin/env python3\n")
	out.WriteString("# ARTEX Proof-Carrying Reproduction Script (stdlib-only Python 3)\n")
	fmt.Fprintf(&out, "# Finding #%d: %s\n", b.FindingID, sanitizeSingleLineComment(b.Title))
	fmt.Fprintf(&out, "# Severity: %s | Completeness: %s\n", sanitizeSingleLineComment(b.Severity), sanitizeSingleLineComment(b.Completeness))
	if b.TargetOrigin != "" {
		fmt.Fprintf(&out, "# Target Origin: %s\n", sanitizeSingleLineComment(b.TargetOrigin))
	}
	if len(b.Parameters) > 0 {
		names := make([]string, 0, len(b.Parameters))
		for _, p := range b.Parameters {
			names = append(names, p.Name)
		}
		fmt.Fprintf(&out, "# Required env vars: %s\n", sanitizeSingleLineComment(strings.Join(names, ", ")))
	}
	out.WriteString("# Exit codes: 0 = REPRODUCED (vulnerable), 1 = NOT REPRODUCED (fix verified), 2 = INCONCLUSIVE / ERROR\n\n")

	out.WriteString("import argparse\n")
	out.WriteString("import base64\n")
	out.WriteString("import gzip\n")
	out.WriteString("import http.client\n")
	out.WriteString("import io\n")
	out.WriteString("import json\n")
	out.WriteString("import os\n")
	out.WriteString("import re\n")
	out.WriteString("import ssl\n")
	out.WriteString("import sys\n")
	out.WriteString("import time\n")
	out.WriteString("import urllib.parse\n")
	out.WriteString("import zlib\n\n")

	out.WriteString("MAX_BODY_BYTES = 262144\n\n")
	out.WriteString("_BUNDLE_B64 = (\n")
	for i := 0; i < len(b64); i += 76 {
		end := min(i+76, len(b64))
		fmt.Fprintf(&out, "    \"%s\"\n", b64[i:end])
	}
	out.WriteString(")\n")
	out.WriteString("BUNDLE = json.loads(base64.b64decode(_BUNDLE_B64).decode(\"utf-8\"))\n\n")

	out.WriteString(reproPythonRuntime)
	return out.String()
}

const reproPythonRuntime = `_PLACEHOLDER_RE = re.compile(r"\{\{(ARTEX_POC_[A-Z0-9_]+)\}\}")


def normalize_content_type(val):
    if not val:
        return ""
    return val.split(";", 1)[0].strip().lower()


def decode_body(raw, content_encoding):
    enc = (content_encoding or "").strip().lower()
    if not enc or enc in ("identity", "none") or not raw:
        return raw[:MAX_BODY_BYTES]
    if enc == "gzip":
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return decomp.decompress(raw, MAX_BODY_BYTES)
        except zlib.error:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                return gz.read(MAX_BODY_BYTES)
    if enc == "deflate":
        try:
            decomp = zlib.decompressobj()
            return decomp.decompress(raw, MAX_BODY_BYTES)
        except zlib.error:
            decomp = zlib.decompressobj(-zlib.MAX_WBITS)
            return decomp.decompress(raw, MAX_BODY_BYTES)
    return raw[:MAX_BODY_BYTES]


def parse_cli_headers(raw_headers):
    parsed = {}
    for item in raw_headers or []:
        if ":" not in item:
            raise ValueError("header must be formatted as Name:Value")
        name, val = item.split(":", 1)
        name = name.strip()
        if not name or any(c in name for c in "\r\n \t") or any(c in val for c in "\r\n\x00"):
            raise ValueError("invalid header name or value")
        parsed[name.lower()] = (name, val.strip())
    return parsed


def substitute_placeholders(text, values):
    if not text:
        return text
    return _PLACEHOLDER_RE.sub(lambda m: values[m.group(1)] if m.group(1) in values else m.group(0), text)


def resolve_target(step, base_url):
    if base_url:
        u = urllib.parse.urlsplit(base_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("invalid --base-url (must be http:// or https://)")
        scheme = u.scheme.lower()
        host = u.hostname
        port = u.port or (443 if scheme == "https" else 80)
        prefix = u.path.rstrip("/")
        return scheme, host, port, prefix
    scheme = (step.get("scheme") or "http").lower()
    host = step.get("host") or ""
    port = int(step.get("port") or (443 if scheme == "https" else 80))
    return scheme, host, port, ""


def evaluate_step(step, status, content_type, location, body_bytes, latency_ms, err_msg):
    exp = step.get("expected") or {}
    res = {
        "index": step.get("index", 0),
        "binding_id": step.get("binding_id", 0),
        "role": step.get("role", "supporting"),
        "method": step.get("method", "GET"),
        "path": step.get("path", "/"),
        "passed": False,
        "latency_ms": latency_ms,
        "expected_status": exp.get("status_code", 0),
        "observed_status": status,
        "expected_content_type": exp.get("content_type_prefix", ""),
        "observed_content_type": normalize_content_type(content_type),
        "observed_bytes": len(body_bytes),
        "failure_reasons": [],
    }
    if err_msg:
        res["error"] = err_msg
        res["failure_reasons"].append("transport_error")
        return res

    passed = True
    exp_status = exp.get("status_code") or 0
    if exp_status > 0 and status != exp_status:
        passed = False
        res["failure_reasons"].append(f"status {status} != expected {exp_status}")

    exp_ct = exp.get("content_type_prefix") or ""
    obs_ct = normalize_content_type(content_type)
    if exp_ct and obs_ct != exp_ct and not obs_ct.startswith(exp_ct):
        passed = False
        res["failure_reasons"].append(f"content_type {obs_ct!r} != expected {exp_ct!r}")

    exp_loc = exp.get("location_prefix") or ""
    if exp_loc:
        matched = bool(location) and location.strip().startswith(exp_loc)
        res["expected_location_prefix"] = exp_loc
        res["observed_location_matched"] = matched
        if not matched:
            passed = False
            res["failure_reasons"].append("location header did not match expected prefix")

    min_bytes = exp.get("min_response_bytes") or 0
    if min_bytes > 0 and len(body_bytes) < min_bytes:
        passed = False
        res["failure_reasons"].append(f"response size {len(body_bytes)} < min {min_bytes}")

    body_text = body_bytes.decode("utf-8", errors="replace")
    matched_markers = []
    missing_markers = []
    for marker in exp.get("body_contains") or []:
        if marker in body_text:
            matched_markers.append(marker)
        else:
            missing_markers.append(marker)
            passed = False
    if matched_markers:
        res["matched_markers"] = matched_markers
    if missing_markers:
        res["missing_markers"] = missing_markers
        res["failure_reasons"].append(f"missing {len(missing_markers)} expected body marker(s)")

    forbidden_found = []
    for marker in exp.get("body_not_contains") or []:
        if marker in body_text:
            forbidden_found.append(marker)
            passed = False
    if forbidden_found:
        res["forbidden_markers_found"] = forbidden_found
        res["failure_reasons"].append(f"matched {len(forbidden_found)} forbidden body marker(s)")

    res["passed"] = passed
    return res


def evaluate_verdict(results):
    if not results:
        return "inconclusive", "no replayable steps were executed"
    for r in results:
        if r.get("error"):
            return "inconclusive", f"step {r['index']} ({r['method']} {r['path']}) encountered a transport error"

    has_proof = any(r.get("role") in ("proof", "verification") for r in results)
    proof_total = 0
    proof_passed = 0
    baseline_total = 0
    baseline_failed = 0
    unexpected_gateway = False

    for r in results:
        is_proof = (not has_proof) or r.get("role") in ("proof", "verification")
        if is_proof:
            proof_total += 1
            if r.get("passed"):
                proof_passed += 1
            elif r.get("observed_status") in (429, 502, 503, 504) and r.get("observed_status") != r.get("expected_status"):
                unexpected_gateway = True
        elif r.get("role") == "baseline":
            baseline_total += 1
            if not r.get("passed"):
                baseline_failed += 1

    if proof_total > 0 and proof_passed == proof_total:
        return "reproduced", f"all {proof_total} proof step(s) matched recorded vulnerability assertions"
    if unexpected_gateway:
        return "inconclusive", "target returned an unexpected availability or rate-limit status (429/502/503/504)"
    if baseline_total > 0 and baseline_failed > 0:
        return "inconclusive", f"{baseline_failed} of {baseline_total} baseline control step(s) also failed"
    return "not_reproduced", f"{proof_total - proof_passed} of {proof_total} proof step(s) no longer matched vulnerability assertions"


def emit_output(as_json, payload, text_lines):
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        for line in text_lines:
            print(line)


def main():
    parser = argparse.ArgumentParser(description="ARTEX deterministic PoC reproduction runner")
    parser.add_argument("--base-url", default="", help="Override target origin (e.g. https://staging.example.test)")
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds (default: 15)")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification (default: verify TLS)")
    parser.add_argument("--allow-mutating", "--yes", dest="allow_mutating", action="store_true", help="Allow mutating HTTP methods (POST/PUT/PATCH/DELETE)")
    parser.add_argument("--header", action="append", default=[], help="Extra or override header as Name:Value (repeatable)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    if args.timeout <= 0:
        print("Error: --timeout must be positive", file=sys.stderr)
        return 2

    steps = BUNDLE.get("steps") or []
    if not steps:
        msg = "bundle has no replayable HTTP steps (narrative_only)"
        emit_output(args.as_json, {"finding_id": BUNDLE.get("finding_id"), "verdict": "inconclusive", "summary": msg, "steps": []}, [f"INCONCLUSIVE: {msg}"])
        return 2

    try:
        cli_headers = parse_cli_headers(args.header)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    mutating_methods = sorted({s.get("method", "POST") for s in steps if s.get("mutating")})
    if mutating_methods and not args.allow_mutating:
        msg = f"refusing mutating HTTP step(s) ({', '.join(mutating_methods)}); pass --allow-mutating or --yes to run"
        emit_output(args.as_json, {"finding_id": BUNDLE.get("finding_id"), "verdict": "inconclusive", "summary": msg, "steps": []}, [f"INCONCLUSIVE: {msg}"])
        return 2

    # Validate required parameterized credentials before sending any traffic.
    params = BUNDLE.get("parameters") or []
    header_param_counts = {}
    for p in params:
        hn = (p.get("header_name") or "").lower()
        if hn:
            header_param_counts[hn] = header_param_counts.get(hn, 0) + 1

    param_values = {}
    missing = []
    for p in params:
        name = p["name"]
        env_val = os.environ.get(name, "")
        if env_val:
            param_values[name] = env_val
            continue
        hn = (p.get("header_name") or "").lower()
        if hn and header_param_counts.get(hn, 0) == 1 and hn in cli_headers:
            param_values[name] = cli_headers[hn][1]
            continue
        if p.get("required", True):
            missing.append(name)

    if missing:
        msg = "missing required credential environment variable(s): " + ", ".join(missing)
        emit_output(args.as_json, {"finding_id": BUNDLE.get("finding_id"), "verdict": "inconclusive", "summary": msg, "missing_parameters": missing, "steps": []}, [f"INCONCLUSIVE: {msg}"])
        return 2

    ssl_ctx = ssl.create_default_context()
    if args.insecure:
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    started = time.monotonic()
    results = []
    for step in steps:
        t0 = time.monotonic()
        try:
            scheme, host, port, prefix = resolve_target(step, args.base_url)
            req_path = substitute_placeholders(step.get("path") or "/", param_values)
            if prefix:
                if not req_path.startswith("/"):
                    req_path = "/" + req_path
                req_path = prefix + req_path

            headers = {}
            header_order = []
            for h in step.get("headers") or []:
                hname = h["name"]
                hval = substitute_placeholders(h["value"], param_values)
                headers[hname.lower()] = (hname, hval)
                header_order.append(hname.lower())
            for k, pair in cli_headers.items():
                if k not in headers:
                    header_order.append(k)
                headers[k] = pair

            send_headers = {}
            seen = set()
            for k in header_order:
                if k in seen:
                    continue
                seen.add(k)
                hname, hval = headers[k]
                send_headers[hname] = hval

            if step.get("body_base64"):
                body_bytes = base64.b64decode(step["body_base64"])
            elif step.get("body_text"):
                body_bytes = substitute_placeholders(step["body_text"], param_values).encode("utf-8")
            else:
                body_bytes = None

            if scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=args.timeout, context=ssl_ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=args.timeout)
            try:
                conn.request(step.get("method", "GET"), req_path, body=body_bytes, headers=send_headers)
                resp = conn.getresponse()
                raw = resp.read(MAX_BODY_BYTES + 1)
                ct = resp.getheader("Content-Type", "")
                ce = resp.getheader("Content-Encoding", "")
                loc = resp.getheader("Location", "")
                decoded = decode_body(raw, ce)
                latency_ms = int((time.monotonic() - t0) * 1000)
                results.append(evaluate_step(step, resp.status, ct, loc, decoded, latency_ms, ""))
            finally:
                conn.close()
        except Exception as exc:
            latency_ms = int((time.monotonic() - t0) * 1000)
            results.append(evaluate_step(step, 0, "", "", b"", latency_ms, f"{type(exc).__name__}: {exc}"))

    verdict, summary = evaluate_verdict(results)
    duration_ms = int((time.monotonic() - started) * 1000)
    payload = {
        "finding_id": BUNDLE.get("finding_id"),
        "title": BUNDLE.get("title"),
        "verdict": verdict,
        "summary": summary,
        "duration_ms": duration_ms,
        "steps": results,
    }
    lines = [
        f"Finding #{BUNDLE.get('finding_id')}: {BUNDLE.get('title')}",
        f"Verdict: {verdict.upper()} ({summary})",
    ]
    for r in results:
        mark = "PASS" if r["passed"] else "FAIL"
        detail = ", ".join(r.get("failure_reasons") or [])
        suffix = f" -- {detail}" if detail else ""
        lines.append(
            f"  [{mark}] step {r['index']} ({r['role']}) {r['method']} {r['path']} "
            f"status={r['observed_status']}/{r['expected_status']} bytes={r['observed_bytes']} {r['latency_ms']}ms{suffix}"
        )
    emit_output(args.as_json, payload, lines)
    if verdict == "reproduced":
        return 0
    if verdict == "not_reproduced":
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
`

// ---------- POSIX sh curl repro script renderer ----------

// RenderReproShell generates a POSIX-compliant `#!/usr/bin/env sh` curl script
// using strict single-quote shell escaping for all untrusted HTTP data and
// `${VAR:?set VAR}` expansion only for ARTEX_POC_* credential placeholders.
func RenderReproShell(b *PoCBundle) string {
	var out strings.Builder
	out.WriteString("#!/usr/bin/env sh\n")
	out.WriteString("set -eu\n")
	if b == nil {
		out.WriteString("printf 'No PoC bundle available\\n' >&2\n")
		out.WriteString("exit 2\n")
		return out.String()
	}

	fmt.Fprintf(&out, "# ARTEX Proof-Carrying curl Reproduction Script\n")
	fmt.Fprintf(&out, "# Finding #%d: %s\n", b.FindingID, sanitizeSingleLineComment(b.Title))
	fmt.Fprintf(&out, "# Severity: %s | Completeness: %s\n", sanitizeSingleLineComment(b.Severity), sanitizeSingleLineComment(b.Completeness))

	if len(b.Steps) == 0 {
		out.WriteString("printf 'Bundle has no replayable HTTP steps (narrative_only)\\n' >&2\n")
		out.WriteString("exit 2\n")
		return out.String()
	}

	out.WriteString("\n")
	fmt.Fprintf(&out, "BASE_URL=${ARTEX_BASE_URL:-%s}\n", shellSingleQuote(b.TargetOrigin))
	out.WriteString("if [ \"${1:-}\" != \"\" ]; then\n")
	out.WriteString("  BASE_URL=\"$1\"\n")
	out.WriteString("fi\n")
	out.WriteString("BASE_URL=${BASE_URL%/}\n")
	out.WriteString("TIMEOUT=${ARTEX_TIMEOUT:-15}\n\n")

	var mutatingMethods []string
	for _, s := range b.Steps {
		if s.Mutating && !slices.Contains(mutatingMethods, s.Method) {
			mutatingMethods = append(mutatingMethods, s.Method)
		}
	}
	if len(mutatingMethods) > 0 {
		fmt.Fprintf(&out, "if [ \"${ALLOW_MUTATING:-0}\" != \"1\" ]; then\n")
		fmt.Fprintf(&out, "  printf 'Refusing mutating HTTP step(s) (%s); re-run with ALLOW_MUTATING=1\\n' >&2\n",
			sanitizeSingleLineComment(strings.Join(mutatingMethods, ", ")))
		out.WriteString("  exit 2\n")
		out.WriteString("fi\n\n")
	}

	knownParams := make(map[string]bool, len(b.Parameters))
	for _, p := range b.Parameters {
		if isValidParamEnvName(p.Name) {
			knownParams[p.Name] = true
			if p.Required {
				fmt.Fprintf(&out, ": \"${%s:?set %s}\"\n", p.Name, p.Name)
			}
		}
	}
	if len(b.Parameters) > 0 {
		out.WriteString("\n")
	}

	for _, step := range b.Steps {
		fmt.Fprintf(&out, "# Step %d (%s): expected status %d\n", step.Index, sanitizeSingleLineComment(step.Role), step.Expected.StatusCode)
		fmt.Fprintf(&out, "printf '\\n=== Step %d (%s) %s ===\\n'\n",
			step.Index,
			sanitizeSingleLineComment(step.Role),
			sanitizeSingleLineComment(step.Method))

		method := sanitizeHTTPMethodToken(step.Method)
		stepPath := step.Path
		if !strings.HasPrefix(stepPath, "/") {
			stepPath = "/" + stepPath
		}
		targetExpr := `"$BASE_URL"` + shellQuoteWithPlaceholders(stepPath, knownParams)

		var curlCmd strings.Builder
		if step.BodyBase64 != "" {
			fmt.Fprintf(&curlCmd, "printf '%%s' %s | base64 -d | ", shellSingleQuote(step.BodyBase64))
		}
		curlCmd.WriteString("curl -sS -i --max-time \"$TIMEOUT\" -X ")
		curlCmd.WriteString(shellSingleQuote(method))
		for _, h := range step.Headers {
			headerLine := h.Name + ": " + h.Value
			curlCmd.WriteString(" \\\n  -H ")
			curlCmd.WriteString(shellQuoteWithPlaceholders(headerLine, knownParams))
		}
		if step.BodyBase64 != "" {
			curlCmd.WriteString(" \\\n  --data-binary @-")
		} else if step.BodyText != "" {
			curlCmd.WriteString(" \\\n  --data-binary ")
			curlCmd.WriteString(shellQuoteWithPlaceholders(step.BodyText, knownParams))
		}
		curlCmd.WriteString(" \\\n  ")
		curlCmd.WriteString(targetExpr)
		curlCmd.WriteString("\n\n")
		out.WriteString(curlCmd.String())
	}

	return out.String()
}

// ---------- Internal compilation, redaction, and assertion helpers ----------

type rawHeader struct {
	name  string
	value string
}

type warningSet struct {
	seen map[string]bool
	out  []string
}

func newWarningSet() *warningSet {
	return &warningSet{seen: map[string]bool{}}
}

func (w *warningSet) add(code string) {
	if code == "" || w.seen[code] {
		return
	}
	w.seen[code] = true
	w.out = append(w.out, code)
}

func (w *warningSet) list() []string {
	if len(w.out) == 0 {
		return nil
	}
	return slices.Clone(w.out)
}

type paramRegistry struct {
	byKey    map[string]int // dedup key -> index in params
	counters map[string]int // prefix -> next 1-based counter
	params   []PoCParam
}

func newParamRegistry() *paramRegistry {
	return &paramRegistry{
		byKey:    map[string]int{},
		counters: map[string]int{},
	}
}

func (r *paramRegistry) register(prefix, kind, headerName, fieldName, scheme, description, rawSecret string, stepIdx int) string {
	sum := sha256.Sum256([]byte(rawSecret))
	key := prefix + "\x00" + strings.ToLower(headerName) + "\x00" + strings.ToLower(fieldName) + "\x00" + hex.EncodeToString(sum[:])
	if idx, ok := r.byKey[key]; ok {
		if !slices.Contains(r.params[idx].StepIndices, stepIdx) {
			r.params[idx].StepIndices = append(r.params[idx].StepIndices, stepIdx)
		}
		return r.params[idx].Name
	}
	r.counters[prefix]++
	name := fmt.Sprintf("%s_%d", prefix, r.counters[prefix])
	r.byKey[key] = len(r.params)
	r.params = append(r.params, PoCParam{
		Name:        name,
		Kind:        kind,
		HeaderName:  headerName,
		FieldName:   fieldName,
		Scheme:      scheme,
		Required:    true,
		Description: description,
		StepIndices: []int{stepIdx},
	})
	return name
}

func (r *paramRegistry) list() []PoCParam {
	if len(r.params) == 0 {
		return nil
	}
	return slices.Clone(r.params)
}

func roleOrder(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "baseline":
		return 0
	case "proof":
		return 1
	case "verification":
		return 2
	default:
		return 3
	}
}

func isSafeHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func sanitizeHTTPMethodToken(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	var b strings.Builder
	for i := 0; i < len(method); i++ {
		c := method[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "GET"
	}
	return b.String()
}

func parsePortOrDefault(scheme, rawPort string) int {
	if rawPort != "" {
		if p, err := strconv.Atoi(rawPort); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	if scheme == "https" {
		return 443
	}
	return 80
}

func formatOrigin(scheme, host string, port int) string {
	isDefault := (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
	if isDefault {
		if strings.Contains(host, ":") {
			return fmt.Sprintf("%s://[%s]", scheme, host)
		}
		return fmt.Sprintf("%s://%s", scheme, host)
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
}

func parseRawHead(head string) (firstLine string, headers []rawHeader) {
	if strings.TrimSpace(head) == "" {
		return "", nil
	}
	normalized := strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	firstLine = strings.TrimSpace(lines[0])
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && len(headers) > 0 {
			headers[len(headers)-1].value += " " + strings.TrimSpace(line)
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			continue
		}
		headers = append(headers, rawHeader{name: name, value: strings.TrimSpace(val)})
	}
	return firstLine, headers
}

func firstHeaderValue(headers []rawHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.name, name) {
			return h.value
		}
	}
	return ""
}

func normalizeContentType(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if semi := strings.IndexByte(raw, ';'); semi >= 0 {
		raw = raw[:semi]
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

type blobStorageError struct{ err error }

func (e blobStorageError) Error() string { return e.err.Error() }
func (e blobStorageError) Unwrap() error { return e.err }

func isBlobStorageError(err error) bool {
	var bse blobStorageError
	return errors.As(err, &bse)
}

func readSnapshotBodyBounded(store *Store, snap db.TrafficEvidenceSnapshot, side, contentEncoding string, limit int) ([]byte, bool, error) {
	length := snap.ReqLen
	if side == "response" {
		length = snap.RespLen
	}
	if store == nil {
		if length == 0 {
			return nil, false, nil
		}
		return nil, false, blobStorageError{err: errors.New("evidence store unavailable for non-empty body")}
	}
	f, _, err := store.OpenBody(snap, side)
	if err != nil {
		return nil, false, blobStorageError{err: err}
	}
	defer f.Close()
	if side == "response" && strings.TrimSpace(contentEncoding) != "" {
		return DecodeHTTPBody(contentEncoding, f, limit)
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, false, blobStorageError{err: err}
	}
	if len(raw) > limit {
		return raw[:limit], true, nil
	}
	return raw, false, nil
}

func isHopByHopHeader(lower string) bool {
	if strings.HasPrefix(lower, "proxy-") {
		return true
	}
	switch lower {
	case "host", "content-length", "transfer-encoding", "connection",
		"keep-alive", "upgrade", "te", "trailer", "accept-encoding":
		return true
	}
	return false
}

// classifySensitiveHeader returns (prefix, kind, sensitive) for sensitive request headers.
func classifySensitiveHeader(name, value string) (prefix, kind, scheme string, sensitive bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization":
		if sp := strings.IndexByte(value, ' '); sp > 0 && sp <= 24 {
			cand := strings.TrimSpace(value[:sp])
			if isASCIIWord(cand) {
				scheme = cand
			}
		}
		return "ARTEX_POC_AUTH_HEADER", "header", scheme, true
	case "cookie":
		return "ARTEX_POC_COOKIE", "cookie", "", true
	case "x-api-key", "api-key", "apikey", "x-apikey", "x-goog-api-key", "ocp-apim-subscription-key", "x-functions-key":
		return "ARTEX_POC_API_KEY", "header", "", true
	case "x-csrf-token", "x-xsrf-token", "csrf-token", "xsrf-token", "x-csrftoken", "anti-csrf-token":
		return "ARTEX_POC_CSRF_TOKEN", "header", "", true
	case "x-auth-token", "x-access-token", "x-session-token", "x-session-id", "x-token",
		"auth-token", "access-token", "session-token", "private-token", "x-gitlab-token",
		"x-github-token", "x-vault-token", "x-amz-security-token", "x-aws-security-token":
		return "ARTEX_POC_AUTH_TOKEN", "header", "", true
	}

	// Non-secret standard browser/CORS/security headers.
	if strings.HasPrefix(lower, "sec-fetch-") || strings.HasPrefix(lower, "sec-ch-") ||
		strings.HasPrefix(lower, "access-control-") || lower == "content-security-policy" ||
		lower == "strict-transport-security" || lower == "cache-control" ||
		lower == "accept" || lower == "accept-language" || lower == "user-agent" ||
		lower == "content-type" || lower == "origin" || lower == "referer" {
		if looksLikeSecretValue(value) {
			return "ARTEX_POC_SECRET_HEADER", "header", "", true
		}
		return "", "", "", false
	}

	// Name-based catch-all for custom auth/session/token/secret headers.
	for _, kw := range []string{"auth", "cookie", "token", "secret", "apikey", "api-key", "password", "passwd", "credential", "session", "jwt", "bearer", "csrf", "xsrf", "signature"} {
		if strings.Contains(lower, kw) {
			return "ARTEX_POC_AUTH_TOKEN", "header", "", true
		}
	}

	// Value-based catch-all for arbitrary header carrying a secret token.
	if looksLikeSecretValue(value) {
		return "ARTEX_POC_SECRET_HEADER", "header", "", true
	}
	return "", "", "", false
}

func isASCIIWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func sanitizeRequestHeaders(in []rawHeader, stepIdx int, params *paramRegistry) (out []PoCHeader, contentType string, paramHit bool) {
	for _, h := range in {
		lower := strings.ToLower(h.name)
		if isHopByHopHeader(lower) {
			continue
		}
		if lower == "content-type" {
			contentType = normalizeContentType(h.value)
		}
		if prefix, kind, scheme, sensitive := classifySensitiveHeader(h.name, h.value); sensitive {
			if strings.TrimSpace(h.value) == "" {
				continue
			}
			desc := fmt.Sprintf("Value for request header %s", h.name)
			if scheme != "" {
				desc = fmt.Sprintf("Value for request header %s (e.g. %s <token>)", h.name, scheme)
			}
			envName := params.register(prefix, kind, h.name, "", scheme, desc, h.value, stepIdx)
			out = append(out, PoCHeader{
				Name:          h.name,
				Value:         "{{" + envName + "}}",
				Parameterized: true,
				ParamName:     envName,
			})
			paramHit = true
			continue
		}

		// Sanitize Referer URLs so credentials or secret query params in Referer never leak.
		val := h.value
		if lower == "referer" {
			val = redactURLString(val)
		} else if redacted := sourceintel.RedactSecrets(val); redacted != val {
			envName := params.register("ARTEX_POC_SECRET_HEADER", "header", h.name, "", "", fmt.Sprintf("Value for request header %s", h.name), h.value, stepIdx)
			out = append(out, PoCHeader{
				Name:          h.name,
				Value:         "{{" + envName + "}}",
				Parameterized: true,
				ParamName:     envName,
			})
			paramHit = true
			continue
		}
		out = append(out, PoCHeader{Name: h.name, Value: val})
	}
	return out, contentType, paramHit
}

func sanitizeURLPathAndQuery(u *url.URL, stepIdx int, params *paramRegistry) (string, bool) {
	paramHit := false
	rawPath := u.EscapedPath()
	if rawPath == "" {
		rawPath = "/"
	}
	// Check path segments for high-confidence secret tokens (e.g. JWT or vendor token in URL path).
	segs := strings.Split(rawPath, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			decoded = seg
		}
		if looksLikeHighConfidenceSecretToken(decoded) {
			envName := params.register("ARTEX_POC_PATH_TOKEN", "path", "", "", "", "Secret token in URL path segment", decoded, stepIdx)
			segs[i] = "{{" + envName + "}}"
			paramHit = true
		}
	}
	rawPath = strings.Join(segs, "/")

	if u.RawQuery == "" {
		return rawPath, paramHit
	}

	parts := strings.Split(u.RawQuery, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		kRaw, vRaw, hasEq := strings.Cut(part, "=")
		if !hasEq || vRaw == "" {
			continue
		}
		kDec, err := url.QueryUnescape(kRaw)
		if err != nil {
			kDec = kRaw
		}
		vDec, err := url.QueryUnescape(vRaw)
		if err != nil {
			vDec = vRaw
		}
		if isSensitiveFieldName(kDec) || looksLikeSecretValue(vDec) {
			prefix := queryParamPrefix(kDec)
			envName := params.register(prefix, "query", "", kDec, "", fmt.Sprintf("Secret value for query parameter %q", kDec), vDec, stepIdx)
			parts[i] = kRaw + "={{" + envName + "}}"
			paramHit = true
		}
	}
	return rawPath + "?" + strings.Join(parts, "&"), paramHit
}

func queryParamPrefix(field string) string {
	lower := strings.ToLower(strings.TrimSpace(field))
	switch {
	case strings.Contains(lower, "api") && strings.Contains(lower, "key"):
		return "ARTEX_POC_API_KEY"
	case strings.Contains(lower, "csrf") || strings.Contains(lower, "xsrf"):
		return "ARTEX_POC_CSRF_TOKEN"
	case strings.Contains(lower, "pass") || lower == "pwd":
		return "ARTEX_POC_PASSWORD"
	case strings.Contains(lower, "cookie") || strings.Contains(lower, "session") || lower == "sid":
		return "ARTEX_POC_SESSION"
	case strings.Contains(lower, "token") || strings.Contains(lower, "jwt") || strings.Contains(lower, "auth"):
		return "ARTEX_POC_TOKEN"
	default:
		return "ARTEX_POC_SECRET"
	}
}

func isSensitiveFieldName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	// Exact matches for sensitive keys (avoids false positives on e.g. "tokenizer" or "keyword").
	switch lower {
	case "password", "passwd", "pwd", "pass", "passphrase", "new_password", "old_password", "current_password", "confirm_password",
		"newpassword", "oldpassword", "currentpassword", "confirmpassword",
		"secret", "client_secret", "clientsecret", "app_secret", "appsecret", "webhook_secret", "shared_secret", "sharedsecret", "signing_secret",
		"api_key", "apikey", "x-api-key", "access_key", "accesskey", "secret_key", "secretkey", "private_key", "privatekey", "subscription_key",
		"token", "access_token", "accesstoken", "refresh_token", "refreshtoken", "id_token", "idtoken", "auth_token", "authtoken",
		"session_token", "sessiontoken", "bearer_token", "reset_token", "verify_token",
		"csrf", "xsrf", "csrf_token", "csrftoken", "xsrf_token", "xsrftoken", "_csrf", "authenticity_token",
		"cookie", "session", "session_id", "sessionid", "sid", "phpsessid", "jsessionid",
		"authorization", "auth", "jwt", "credential", "credentials",
		"x-amz-signature", "x-amz-security-token", "x-amz-credential", "sig", "signature":
		return true
	}
	for _, suffix := range []string{"_password", "_passwd", "_secret", "_token", "_api_key", "_apikey", "_jwt", "_cookie", "_session_id", "_private_key", "_credential"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	for _, suffix := range []string{"-password", "-secret", "-token", "-api-key", "-apikey", "-cookie", "-session", "-signature"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func sanitizeRequestBody(body, contentType string, stepIdx int, params *paramRegistry) (string, bool) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return body, false
	}

	// JSON request body: recursively parameterize sensitive fields & secret values.
	if strings.Contains(contentType, "json") || (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) || (strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		var parsed any
		dec := json.NewDecoder(strings.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			changed := false
			sanitized := sanitizeJSONValue(parsed, "", stepIdx, params, &changed)
			if changed {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(sanitized); err == nil {
					return strings.TrimRight(buf.String(), "\n"), true
				}
			}
			// Even if structured pass didn't change, verify no raw secret remains.
			if redacted := redactText(body); redacted != body {
				return redacted, true
			}
			return body, false
		}
	}

	// Form-urlencoded request body: parameterize sensitive keys preserving order.
	if contentType == "application/x-www-form-urlencoded" || looksLikeFormBody(trimmed) {
		parts := strings.Split(body, "&")
		changed := false
		for i, part := range parts {
			kRaw, vRaw, hasEq := strings.Cut(part, "=")
			if !hasEq || vRaw == "" {
				continue
			}
			kDec, err := url.QueryUnescape(kRaw)
			if err != nil {
				kDec = kRaw
			}
			vDec, err := url.QueryUnescape(vRaw)
			if err != nil {
				vDec = vRaw
			}
			if isSensitiveFieldName(kDec) || looksLikeSecretValue(vDec) {
				prefix := queryParamPrefix(kDec)
				envName := params.register(prefix, "body_field", "", kDec, "", fmt.Sprintf("Secret value for form field %q", kDec), vDec, stepIdx)
				parts[i] = kRaw + "={{" + envName + "}}"
				changed = true
			}
		}
		if changed {
			return strings.Join(parts, "&"), true
		}
	}

	// Generic text body fallback (XML, GraphQL, multipart, raw text).
	replaced, changed := replaceSecretTokensInText(body, stepIdx, params)
	if redacted := redactText(replaced); redacted != replaced {
		return redacted, true
	}
	return replaced, changed
}

func looksLikeFormBody(s string) bool {
	if strings.ContainsAny(s, "\r\n<>{}[]") || !strings.Contains(s, "=") {
		return false
	}
	for part := range strings.SplitSeq(s, "&") {
		k, _, ok := strings.Cut(part, "=")
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			return false
		}
	}
	return true
}

func sanitizeJSONValue(v any, key string, stepIdx int, params *paramRegistry, changed *bool) any {
	switch tv := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(tv))
		for _, k := range keys {
			out[k] = sanitizeJSONValue(tv[k], k, stepIdx, params, changed)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = sanitizeJSONValue(elem, key, stepIdx, params, changed)
		}
		return out
	case string:
		if tv != "" && (isSensitiveFieldName(key) || looksLikeSecretValue(tv)) {
			prefix := queryParamPrefix(key)
			desc := "Secret value in JSON request body"
			if key != "" {
				desc = fmt.Sprintf("Secret value for JSON field %q", key)
			}
			envName := params.register(prefix, "body_field", "", key, "", desc, tv, stepIdx)
			*changed = true
			return "{{" + envName + "}}"
		}
		return tv
	default:
		return v
	}
}

var (
	reHighConfSecret = regexp.MustCompile(`(?i)(?:eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)`)
	reAuthBearerVal  = regexp.MustCompile(`(?i)^\s*(?:Bearer|Basic|Digest|Token|AWS4-HMAC-SHA256)\s+\S{6,}`)
	reInlineAssign   = regexp.MustCompile(`(?i)\b(password|passwd|pwd|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|csrf[_-]?token|xsrf[_-]?token|session[_-]?id)\b(\s*[:=]\s*)(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s&;,<>'"\r\n]{4,512}))`)
	rePlaceholderTok = regexp.MustCompile(`\{\{(ARTEX_POC_[A-Z0-9_]+)\}\}`)
	reValidParamEnv  = regexp.MustCompile(`^ARTEX_POC_[A-Z0-9_]+$`)
)

func looksLikeHighConfidenceSecretToken(s string) bool {
	if s == "" {
		return false
	}
	return reHighConfSecret.MatchString(s)
}

func looksLikeSecretValue(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	if reHighConfSecret.MatchString(s) || reAuthBearerVal.MatchString(s) {
		return true
	}
	return sourceintel.RedactSecrets(s) != s
}

func replaceSecretTokensInText(s string, stepIdx int, params *paramRegistry) (string, bool) {
	changed := false
	out := reHighConfSecret.ReplaceAllStringFunc(s, func(match string) string {
		envName := params.register("ARTEX_POC_TOKEN", "token", "", "", "", "Secret token in request body", match, stepIdx)
		changed = true
		return "{{" + envName + "}}"
	})
	out = reInlineAssign.ReplaceAllStringFunc(out, func(match string) string {
		sub := reInlineAssign.FindStringSubmatch(match)
		if len(sub) < 6 {
			return match
		}
		key, sep := sub[1], sub[2]
		val, quote := sub[5], ""
		switch {
		case sub[3] != "":
			val, quote = sub[3], `"`
		case sub[4] != "":
			val, quote = sub[4], `'`
		}
		if strings.HasPrefix(val, "{{ARTEX_POC_") {
			return match
		}
		prefix := queryParamPrefix(key)
		envName := params.register(prefix, "body_field", "", key, "", fmt.Sprintf("Secret value for field %q", key), val, stepIdx)
		changed = true
		return key + sep + quote + "{{" + envName + "}}" + quote
	})
	return out, changed
}

func redactURLString(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return redactText(raw)
	}
	u.User = nil
	if u.RawQuery != "" {
		parts := strings.Split(u.RawQuery, "&")
		for i, part := range parts {
			kRaw, vRaw, ok := strings.Cut(part, "=")
			if !ok || vRaw == "" {
				continue
			}
			kDec, _ := url.QueryUnescape(kRaw)
			vDec, _ := url.QueryUnescape(vRaw)
			if isSensitiveFieldName(kDec) || looksLikeSecretValue(vDec) {
				parts[i] = kRaw + "=[REDACTED]"
			}
		}
		u.RawQuery = strings.Join(parts, "&")
	}
	return redactText(u.String())
}

func redactText(s string) string {
	if s == "" {
		return ""
	}
	out := sourceintel.RedactSecrets(s)
	out = reHighConfSecret.ReplaceAllString(out, "[REDACTED]")
	out = reInlineAssign.ReplaceAllStringFunc(out, func(match string) string {
		sub := reInlineAssign.FindStringSubmatch(match)
		if len(sub) < 6 {
			return "[REDACTED]"
		}
		key, sep := sub[1], sub[2]
		if sub[3] != "" {
			return key + sep + `"[REDACTED]"`
		}
		if sub[4] != "" {
			return key + sep + `'[REDACTED]'`
		}
		return key + sep + "[REDACTED]"
	})
	return out
}

func buildProofBasis(f *db.DBFinding) string {
	var parts []string
	if f.PoELevel > 0 {
		parts = append(parts, fmt.Sprintf("POE L%d", f.PoELevel))
	}
	if st := strings.TrimSpace(f.VerificationStatus); st != "" {
		parts = append(parts, "verification="+st)
	}
	detail := strings.TrimSpace(f.ConfidenceRationale)
	if detail == "" {
		detail = strings.TrimSpace(f.Summary)
	}
	if detail != "" {
		parts = append(parts, truncateRunes(collapseSpaces(redactText(detail)), 280))
	}
	return strings.Join(parts, "; ")
}

// ---------- Deterministic response assertion extraction ----------

var (
	reEmail          = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)
	reUUID           = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reISOTimestamp   = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?`)
	reRFCDate        = regexp.MustCompile(`\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\b`)
	reUnixEpoch      = regexp.MustCompile(`\b1[5-9]\d{8,11}\b`)
	reLongHex        = regexp.MustCompile(`\b[0-9a-fA-F]{24,}\b`)
	reLongOpaqueTok  = regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`)
	reCardLike       = regexp.MustCompile(`\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b`)
	reSSNLike        = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	reVolatileField  = regexp.MustCompile(`(?i)\b(?:request[_-]?id|trace[_-]?id|correlation[_-]?id|cf-ray|x-amzn-requestid|nonce|csrf|xsrf|timestamp|expires|expires_at|created_at|updated_at|session[_-]?id|cookie|authorization|password|secret|token|jwt|api[_-]?key|email)\b`)
	reHTMLTitle      = regexp.MustCompile(`(?is)<title[^>]*>([^<]{4,120})</title>`)
	reHTMLHeading    = regexp.MustCompile(`(?is)<h[12][^>]*>([^<]{4,120})</h[12]>`)
	reBacktickQuote  = regexp.MustCompile("`([^`\r\n]{6,80})`")
	reDoubleQuoted   = regexp.MustCompile(`"([^"\r\n]{6,80})"`)
	reHighSignalSigs = []string{
		"SQL syntax",
		"syntax error at or near",
		"SQLSTATE[",
		"Unclosed quotation mark",
		"PostgreSQL",
		"MySQL",
		"sqlite3",
		"SQLiteException",
		"PDOException",
		"ORA-0",
		"ODBC",
		"pg_query",
		"mysql_fetch",
		"root:x:0:0:",
		"[extensions]",
		"[fonts]",
		"ami-id",
		"instance-id",
		"iam/security-credentials",
		"uid=0(root)",
		"Traceback (most recent call last):",
		"Exception in thread",
		"Fatal error:",
		"Stack trace:",
		"System.NullReferenceException",
		"TemplateSyntaxError",
		"ReferenceError:",
		"SyntaxError:",
		"java.lang.",
	}
)

var volatileJSONKeys = map[string]bool{
	"timestamp": true, "time": true, "date": true, "created_at": true, "updated_at": true,
	"expires": true, "expires_at": true, "exp": true, "iat": true, "nbf": true,
	"request_id": true, "requestid": true, "req_id": true, "trace_id": true, "traceid": true,
	"correlation_id": true, "span_id": true, "nonce": true, "csrf": true, "xsrf": true,
	"csrf_token": true, "xsrf_token": true, "token": true, "access_token": true, "refresh_token": true,
	"id_token": true, "jwt": true, "cookie": true, "session": true, "session_id": true, "sid": true,
	"password": true, "passwd": true, "secret": true, "api_key": true, "apikey": true,
	"email": true, "user_email": true, "phone": true, "ssn": true, "authorization": true,
}

var prioritizedJSONKeys = map[string]bool{
	"error": true, "err": true, "message": true, "detail": true, "details": true,
	"status": true, "role": true, "admin": true, "is_admin": true, "permissions": true,
	"records": true, "users": true, "accounts": true, "items": true, "data": true,
	"sql": true, "query": true, "stack": true, "exception": true, "code": true,
	"type": true, "title": true, "flag": true, "output": true, "result": true,
}

func buildAssertion(status int, ct string, respHeaders []rawHeader, respBody []byte, respText string, respBinary bool, reqURL *url.URL, findingQuotes, baselineTexts []string) PoCAssertion {
	a := PoCAssertion{
		StatusCode:        status,
		ContentTypePrefix: ct,
	}
	if len(respBody) > 0 {
		a.BaselineBodyBytes = len(respBody)
		if len(respBody) >= 16 {
			a.MinResponseBytes = max(1, len(respBody)/2)
		} else {
			a.MinResponseBytes = 1
		}
	}

	// Capture Location prefix for 3xx redirects (e.g. Open Redirect), redacted.
	if status >= 300 && status < 400 {
		if loc := strings.TrimSpace(firstHeaderValue(respHeaders, "location")); loc != "" {
			safeLoc := sanitizeLocationAssertion(loc)
			if safeLoc != "" {
				a.LocationPrefix = safeLoc
			}
		}
	}

	if respBinary || respText == "" {
		return a
	}

	a.BodyContains = extractSafeBodyMarkers(respText, ct, reqURL, findingQuotes, baselineTexts)
	return a
}

func sanitizeLocationAssertion(loc string) string {
	// Never emit raw secrets inside Location assertions.
	if looksLikeSecretValue(loc) {
		if u, err := url.Parse(loc); err == nil && u.Scheme != "" && u.Hostname() != "" {
			u.User = nil
			u.RawQuery = ""
			u.Fragment = ""
			cand := u.String()
			if !looksLikeSecretValue(cand) {
				return cand
			}
		}
		return ""
	}
	if u, err := url.Parse(loc); err == nil {
		if u.User != nil {
			return ""
		}
		for k, vals := range u.Query() {
			if isSensitiveFieldName(k) {
				u.RawQuery = ""
				u.Fragment = ""
				return u.String()
			}
			for _, v := range vals {
				if looksLikeSecretValue(v) {
					u.RawQuery = ""
					u.Fragment = ""
					return u.String()
				}
			}
		}
	}
	return truncateRunes(loc, 160)
}

func extractSafeBodyMarkers(respText, ct string, reqURL *url.URL, findingQuotes, baselineTexts []string) []string {
	var uniqueCandidates []string
	var fallbackCandidates []string

	inBaseline := func(m string) bool {
		for _, bt := range baselineTexts {
			if strings.Contains(bt, m) {
				return true
			}
		}
		return false
	}

	seen := map[string]bool{}
	push := func(cand string) {
		cand = strings.TrimSpace(cand)
		if cand == "" || seen[cand] || !strings.Contains(respText, cand) || !isSafeAssertionMarker(cand) {
			return
		}
		seen[cand] = true
		if len(baselineTexts) > 0 && !inBaseline(cand) {
			uniqueCandidates = append(uniqueCandidates, cand)
		} else {
			fallbackCandidates = append(fallbackCandidates, cand)
		}
	}

	// Tier 1: Known high-signal vulnerability signatures present verbatim.
	for _, sig := range reHighSignalSigs {
		if strings.Contains(respText, sig) {
			push(sig)
		}
	}

	// Tier 1b: Non-secret reflected request query payloads (e.g. XSS/canary strings).
	if reqURL != nil && reqURL.RawQuery != "" {
		qKeys := make([]string, 0)
		qMap := reqURL.Query()
		for k := range qMap {
			qKeys = append(qKeys, k)
		}
		sort.Strings(qKeys)
		for _, k := range qKeys {
			if isSensitiveFieldName(k) {
				continue
			}
			for _, v := range qMap[k] {
				if utf8.RuneCountInString(v) >= pocMinMarkerRunes && utf8.RuneCountInString(v) <= pocMaxMarkerRunes {
					push(v)
				}
			}
		}
	}

	// Tier 1c: Verbatim safe quotes mentioned in the finding summary/evidence.
	for _, q := range findingQuotes {
		push(q)
	}

	// Tier 2: Structured JSON keys and diagnostic string values.
	trimmed := strings.TrimSpace(respText)
	if strings.Contains(ct, "json") || strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil && len(obj) > 0 {
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			// Prioritized diagnostic values first, then key literals.
			for _, k := range keys {
				kl := strings.ToLower(k)
				if volatileJSONKeys[kl] || isSensitiveFieldName(kl) {
					continue
				}
				if prioritizedJSONKeys[kl] {
					if sv, ok := obj[k].(string); ok {
						push(sv)
					}
				}
			}
			for _, k := range keys {
				kl := strings.ToLower(k)
				if volatileJSONKeys[kl] || isSensitiveFieldName(kl) {
					continue
				}
				keyTok := fmt.Sprintf("%q:", k)
				if strings.Contains(respText, keyTok) && prioritizedJSONKeys[kl] {
					push(keyTok)
				}
			}
			for _, k := range keys {
				kl := strings.ToLower(k)
				if volatileJSONKeys[kl] || isSensitiveFieldName(kl) {
					continue
				}
				keyTok := fmt.Sprintf("%q:", k)
				if strings.Contains(respText, keyTok) {
					push(keyTok)
				}
			}
		}
	}

	// Tier 3: HTML title and main headings.
	if strings.Contains(ct, "html") || strings.Contains(ct, "xml") {
		if m := reHTMLTitle.FindStringSubmatch(respText); len(m) == 2 {
			push(strings.TrimSpace(m[1]))
		}
		if m := reHTMLHeading.FindStringSubmatch(respText); len(m) == 2 {
			push(strings.TrimSpace(m[1]))
		}
	}

	// Tier 4: Stable short lines from plain-text or unstructured responses.
	for line := range strings.SplitSeq(respText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || isBoilerplateLine(line) {
			continue
		}
		if utf8.RuneCountInString(line) > pocMaxMarkerRunes {
			continue
		}
		push(line)
		if len(uniqueCandidates)+len(fallbackCandidates) >= pocMaxMarkers*3 {
			break
		}
	}

	// Combine unique-to-proof markers first, then fallback markers, removing
	// redundant substrings and capping at pocMaxMarkers.
	combined := append(uniqueCandidates, fallbackCandidates...)
	var selected []string
	for _, cand := range combined {
		if len(selected) >= pocMaxMarkers {
			break
		}
		redundant := false
		for _, existing := range selected {
			if strings.Contains(existing, cand) || strings.Contains(cand, existing) {
				redundant = true
				break
			}
		}
		if !redundant {
			selected = append(selected, cand)
		}
	}
	return selected
}

func extractFindingCandidateQuotes(f *db.DBFinding) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] || !isSafeAssertionMarker(s) {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, src := range []string{f.Summary, f.ConfidenceRationale, f.Evidence} {
		for _, m := range reBacktickQuote.FindAllStringSubmatch(src, 12) {
			add(m[1])
		}
		for _, m := range reDoubleQuoted.FindAllStringSubmatch(src, 12) {
			add(m[1])
		}
	}
	return out
}

func isSafeAssertionMarker(s string) bool {
	if s == "" || strings.ContainsAny(s, "\r\n\x00") {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < pocMinMarkerRunes || n > pocMaxMarkerRunes {
		return false
	}
	// Reject control characters.
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	// Reject secrets, PII, timestamps, UUIDs, request IDs, and long opaque tokens.
	if looksLikeSecretValue(s) || redactText(s) != s {
		return false
	}
	if reEmail.MatchString(s) || reUUID.MatchString(s) || reISOTimestamp.MatchString(s) ||
		reRFCDate.MatchString(s) || reUnixEpoch.MatchString(s) || reLongHex.MatchString(s) ||
		reCardLike.MatchString(s) || reSSNLike.MatchString(s) || reVolatileField.MatchString(s) {
		return false
	}
	for _, tok := range reLongOpaqueTok.FindAllString(s, -1) {
		if hasMixedAlphaNum(tok) {
			return false
		}
	}
	return true
}

func hasMixedAlphaNum(s string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range s {
		switch {
		case unicode.IsLetter(r):
			hasLetter = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
		if hasLetter && hasDigit {
			return true
		}
	}
	return false
}

func isBoilerplateLine(line string) bool {
	lower := strings.ToLower(strings.TrimSpace(line))
	for _, prefix := range []string{"<!doctype", "<html", "</html>", "<head", "</head>", "<meta ", "<link ", "<body", "</body>", "<script", "</script>", "<style", "</style>"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isStrongAssertion(a PoCAssertion) bool {
	if a.StatusCode <= 0 {
		return false
	}
	return len(a.BodyContains) > 0 || a.LocationPrefix != "" || (a.ContentTypePrefix != "" && a.MinResponseBytes > 0)
}

// ---------- Escaping and text sanitization helpers ----------

func sanitizeSingleLineComment(s string) string {
	s = redactText(s)
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return truncateRunes(strings.TrimSpace(b.String()), 160)
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxRunes])
}

func isValidParamEnvName(name string) bool {
	return reValidParamEnv.MatchString(name)
}

// shellSingleQuote wraps s in strict POSIX single quotes so no shell
// metacharacters, command substitutions, or variable expansions can execute.
func shellSingleQuote(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellQuoteWithPlaceholders quotes every untrusted literal segment with
// shellSingleQuote while expanding only known {{ARTEX_POC_*}} parameter tokens
// as "${VAR:?set VAR}".
func shellQuoteWithPlaceholders(s string, knownParams map[string]bool) string {
	s = strings.ReplaceAll(s, "\x00", "")
	locs := rePlaceholderTok.FindAllStringSubmatchIndex(s, -1)
	if len(locs) == 0 {
		return shellSingleQuote(s)
	}
	var b strings.Builder
	pos := 0
	for _, loc := range locs {
		if loc[0] > pos {
			b.WriteString(shellSingleQuote(s[pos:loc[0]]))
		}
		varName := s[loc[2]:loc[3]]
		if knownParams[varName] && isValidParamEnvName(varName) {
			fmt.Fprintf(&b, `"${%s:?set %s}"`, varName, varName)
		} else {
			b.WriteString(shellSingleQuote(s[loc[0]:loc[1]]))
		}
		pos = loc[1]
	}
	if pos < len(s) {
		b.WriteString(shellSingleQuote(s[pos:]))
	}
	if b.Len() == 0 {
		return "''"
	}
	return b.String()
}
