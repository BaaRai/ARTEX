package server

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/andybalholm/brotli"
)

// Finding verification dispatches to modality-specific server-side validators.
// Legacy HTTP calls retain the S1 receipt check; typed recorded-callback calls
// instead prove the exact activity/allocation linkage. No validator trusts a
// model-declared verification status, impact, or evidence kind by itself.

const (
	verificationMinPOE        = 3
	verificationMinQuoteRunes = 8       // shorter normalized quotes are ignored: "x7" proves nothing
	verificationReadCap       = 4 << 20 // bytes read per bound body; a quote beyond this cannot be confirmed
	verificationNoteQuoteLen  = 60

	verificationEvidenceHTTPResponse = "http_response"
	verificationEvidenceOOBCallback  = "oob_callback"
)

// findingVerificationEvidence is the optional typed extension to
// update_finding_report. HTTP uses the already-bound proof snapshots and needs
// no reference fields. OOB requires both stable references so a late callback
// recorded by the DNSLog writer can be checked without trusting report prose.
type findingVerificationEvidence struct {
	Kind         string `json:"kind"`
	ActivityID   int64  `json:"activity_id"`
	AllocationID string `json:"allocation_id"`
	ActivityRef  string `json:"-"` // built-in oob interaction ID, whose native form is "oob-N"
}

func validBuiltinOOBInteractionID(ref string) bool {
	digits, ok := strings.CutPrefix(ref, "oob-")
	if !ok || digits == "" {
		return false
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	return err == nil && n > 0 && "oob-"+strconv.FormatUint(n, 10) == ref
}

// UnmarshalJSON preserves the numeric DNSLog activity contract while accepting
// the built-in oob package's actual string interaction identity on the same
// activity_id wire field. No callback or allocation content is inferred here.
func (e *findingVerificationEvidence) UnmarshalJSON(data []byte) error {
	var wire struct {
		Kind         string          `json:"kind"`
		ActivityID   json.RawMessage `json:"activity_id"`
		AllocationID string          `json:"allocation_id"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*e = findingVerificationEvidence{Kind: wire.Kind, AllocationID: wire.AllocationID}
	if len(wire.ActivityID) == 0 || string(wire.ActivityID) == "null" {
		return nil
	}
	var ref string
	if err := json.Unmarshal(wire.ActivityID, &ref); err == nil {
		if !validBuiltinOOBInteractionID(ref) {
			return fmt.Errorf("invalid built-in OOB interaction ID")
		}
		e.ActivityRef = ref
		return nil
	}
	return json.Unmarshal(wire.ActivityID, &e.ActivityID)
}

type findingVerificationInput struct {
	evidence *findingVerificationEvidence
	poe      int
	quotes   []string
}

type findingVerificationAssessment struct {
	status            string
	note              string
	poe               int   // server-approved value to persist; OOB does not adopt declarations
	oobActivityID     int64 // positive only for a verified OOB callback to claim atomically
	oobExpectation    db.FindingOOBVerificationExpectation
	verifiedReference string // non-sensitive success detail for the tool response
}

// boundBody is one bound response body, read through the evidence store and
// normalized for the substring check.
type boundBody struct {
	claimOnly string // callback/telemetry acknowledgement cannot corroborate execution
	text      string // whitespace-normalized text (only when !nonText)
	// outputs and restrictOutput describe a callback acknowledgement that also
	// carries actual output: only these original member fragments may
	// corroborate a quote, while acknowledgement fields keep the receipt note.
	outputs        []string
	restrictOutput bool
	truncated      bool // body was longer than verificationReadCap
	nonText        bool // binary or non-UTF-8 content: never claimed as a match
}

// normalizeEvidenceText trims and collapses every run of whitespace to one space.
// Case is kept.
func normalizeEvidenceText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// decodeEvidenceBody undoes the HTTP Content-Encoding declared in respHead on a
// captured response body, returning at most limit decoded bytes. Only identity
// and one layer of gzip, deflate or br are handled. Any other coding, a stacked
// coding or a stream that does not decode is an error: the raw bytes are never
// returned in place of a failed decode.
func decodeEvidenceBody(respHead string, raw []byte, limit int) (out []byte, truncated bool, err error) {
	coding := ""
	for line := range strings.SplitSeq(respHead, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "Content-Encoding") {
			continue
		}
		for v := range strings.SplitSeq(value, ",") {
			switch v = strings.ToLower(strings.TrimSpace(v)); v {
			case "", "identity":
			case "gzip", "deflate", "br":
				if coding != "" {
					return nil, false, fmt.Errorf("unsupported content-encoding: more than one compressed layer")
				}
				coding = v
			default:
				return nil, false, fmt.Errorf("unsupported content-encoding: %q", v)
			}
		}
	}
	if coding == "" || len(raw) == 0 {
		return raw, false, nil
	}
	var zr io.Reader
	switch {
	case coding == "gzip":
		zr, err = gzip.NewReader(bytes.NewReader(raw))
	case coding == "br":
		zr = brotli.NewReader(bytes.NewReader(raw))
	case len(raw) >= 2 && raw[0]&0x0f == 8 && raw[0]>>4 <= 7 && (uint(raw[0])<<8|uint(raw[1]))%31 == 0:
		// HTTP "deflate" is the zlib format (RFC 9110); some servers send a bare
		// deflate stream instead, told apart by the zlib header.
		zr, err = zlib.NewReader(bytes.NewReader(raw))
	default:
		zr = flate.NewReader(bytes.NewReader(raw))
	}
	if err == nil {
		out, err = io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s body: %w", coding, err)
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// readBoundResponse reads the response side of a bound snapshot through the
// evidence store (same bytes the UI shows), capped at verificationReadCap, and
// decodes its Content-Encoding under the same cap.
func readBoundResponse(store *evidence.Store, snap db.TrafficEvidenceSnapshot) (boundBody, error) {
	f, _, err := store.OpenBody(snap, "response")
	if err != nil {
		return boundBody{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, verificationReadCap+1))
	if err != nil {
		return boundBody{}, err
	}
	var bb boundBody
	if len(raw) > verificationReadCap {
		bb.truncated = true
		raw = raw[:verificationReadCap]
	}
	raw, cut, err := decodeEvidenceBody(snap.RespHead, raw, verificationReadCap)
	if err != nil {
		return boundBody{}, err
	}
	if cut {
		bb.truncated = true
	}
	if bb.truncated {
		// The cap may cut a multi-byte rune: drop at most UTFMax-1 trailing bytes.
		for i := 0; i < utf8.UTFMax-1 && !utf8.Valid(raw) && len(raw) > 0; i++ {
			raw = raw[:len(raw)-1]
		}
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		bb.nonText = true
		return bb, nil
	}
	bb.text = normalizeEvidenceText(string(raw))
	return bb, nil
}

// assessFindingVerification selects exactly one modality. An omitted evidence
// object is the legacy HTTP contract, never an inferred OOB proof. Conversely,
// invalid typed OOB evidence never falls back to otherwise-valid HTTP quotes.
func (s *Server) assessFindingVerification(ctx context.Context, findingID int64, in findingVerificationInput) findingVerificationAssessment {
	kind := verificationEvidenceHTTPResponse
	if in.evidence != nil {
		kind = in.evidence.Kind
		if kind == "" {
			return findingVerificationAssessment{status: db.VerificationUnverified, note: "verification_evidence.kind is required"}
		}
	}
	switch kind {
	case verificationEvidenceHTTPResponse:
		return s.assessHTTPResponseVerification(ctx, findingID, in)
	case verificationEvidenceOOBCallback:
		return s.assessOOBCallbackVerification(findingID, in.evidence)
	default:
		return findingVerificationAssessment{status: db.VerificationUnverified, note: "unsupported verification evidence kind"}
	}
}

// assessHTTPResponseVerification preserves the legacy bound-snapshot, PoE and
// verbatim-quote rules for both untyped calls and explicit http_response.
func (s *Server) assessHTTPResponseVerification(ctx context.Context, findingID int64, in findingVerificationInput) findingVerificationAssessment {
	if in.evidence != nil && (in.evidence.ActivityID != 0 || in.evidence.AllocationID != "") {
		return findingVerificationAssessment{status: db.VerificationUnverified, note: "http_response evidence does not accept activity_id or allocation_id", poe: in.poe}
	}
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "finding read error: " + err.Error(), poe: in.poe}
	}
	if finding == nil {
		return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "finding not found", poe: in.poe}
	}
	tr, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "binding read error: " + err.Error(), poe: in.poe}
	}
	var proofs []db.FindingTrafficBinding
	for _, b := range tr.Bindings {
		if b.Role == "proof" || b.Role == "verification" {
			proofs = append(proofs, b)
		}
	}
	if len(proofs) == 0 {
		return findingVerificationAssessment{status: db.VerificationUnverified, note: "no proof traffic bound", poe: in.poe}
	}
	if db.IsCORSFinding(finding.VulnClass) {
		for _, proof := range proofs {
			if err := db.ValidateCORSProofHeads(proof.Snapshot.ReqHead, proof.Snapshot.RespHead); err != nil {
				return findingVerificationAssessment{status: db.VerificationUnverified, note: "CORS proof validation failed: " + err.Error(), poe: in.poe}
			}
		}
	}
	if in.poe < verificationMinPOE {
		return findingVerificationAssessment{status: db.VerificationUnverified, note: fmt.Sprintf("POE L%d below L3", in.poe), poe: in.poe}
	}
	if len(in.quotes) == 0 {
		return findingVerificationAssessment{status: db.VerificationUnverified, note: "no evidence quotes provided", poe: in.poe}
	}
	var checked []string
	for _, q := range in.quotes {
		if utf8.RuneCountInString(normalizeEvidenceText(q)) >= verificationMinQuoteRunes {
			checked = append(checked, q)
		}
	}
	if len(checked) == 0 {
		return findingVerificationAssessment{status: db.VerificationUnverified, note: "evidence quote too short", poe: in.poe}
	}
	store := s.evidenceStore()
	bodies := make([]boundBody, 0, len(proofs))
	for _, b := range proofs {
		if err := validateVerificationBinding(b); err != nil {
			return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "evidence provenance invalid: " + err.Error(), poe: in.poe}
		}
		bb, err := readBoundResponse(store, b.Snapshot)
		if err != nil {
			// Fail closed: an unreadable body is never an "unverified" verdict.
			return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "evidence body unreadable: " + err.Error(), poe: in.poe}
		}
		cl := classifyBoundBody(b.Snapshot, bb)
		bb.claimOnly, bb.outputs, bb.restrictOutput = cl.note, cl.outputs, cl.restrictOutput
		bodies = append(bodies, bb)
	}
	status, note := assessBoundQuotes(checked, bodies)
	return findingVerificationAssessment{status: status, note: note, poe: in.poe}
}

// validateVerificationBinding accepts only an immutable traffic snapshot whose
// binding, source record and snapshot identity still agree. The rewritten flag
// is authoritative; rule IDs remain optional because hook and imported
// exchanges can record a rewrite without a rule identifier.
func validateVerificationBinding(b db.FindingTrafficBinding) error {
	if b.Role != "proof" && b.Role != "verification" {
		return fmt.Errorf("role %q is not proof evidence", b.Role)
	}
	if strings.TrimSpace(b.Snapshot.SourceTrafficID) == "" {
		return errors.New("traffic source is missing")
	}
	if b.SnapshotID == "" || b.Snapshot.ID == "" {
		return errors.New("traffic snapshot identity is missing")
	}
	if b.SnapshotID != b.Snapshot.ID {
		return errors.New("binding and traffic snapshot identities differ")
	}
	if got := db.TrafficSnapshotID(b.Snapshot); got != b.Snapshot.ID {
		return errors.New("traffic snapshot identity does not match its contents")
	}
	if !b.Snapshot.Rewritten && len(b.Snapshot.RewriteRuleIDs) != 0 {
		return errors.New("unrewritten traffic carries rewrite provenance")
	}
	return nil
}

func assessBoundQuotes(quotes []string, bodies []boundBody) (status, note string) {
	for _, q := range quotes {
		nq := normalizeEvidenceText(q)
		if nq == "" {
			return db.VerificationUnverified, "evidence quote is empty"
		}
		if quoteInBodies(nq, bodies) {
			continue
		}
		for _, bb := range bodies {
			if !bb.truncated && bb.claimOnly != "" && strings.Contains(bb.text, nq) {
				return db.VerificationUnverified, bb.claimOnly
			}
		}
		for _, bb := range bodies {
			if bb.nonText {
				return db.VerificationNotAssessed, "non-text evidence"
			}
		}
		for _, bb := range bodies {
			if bb.truncated {
				return db.VerificationNotAssessed, "evidence read incomplete: quote not found within read cap of bound evidence"
			}
		}
		return db.VerificationUnverified, "quote not found in bound evidence: " + shortQuote(q)
	}
	return db.VerificationVerified, ""
}

// normalizedOOBVulnerabilityClass compares the allocation's captured payload
// class with the finding's structured vulnclass, not with report prose. Common
// spellings of the DNSLog tool's documented classes share a canonical token.
// Unknown classes still compare exactly after case/punctuation normalization;
// this is correlation, not a semantic or cryptographic proof of vulnerability.
func normalizedOOBVulnerabilityClass(class string) string {
	compact := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, strings.TrimSpace(class))
	switch compact {
	case "ssrf", "serversiderequestforgery":
		return "ssrf"
	case "xxe", "xmlexternalentity", "xmlexternalentityinjection":
		return "xxe"
	case "rce", "remotecodeexecution", "codeexecution", "commandinjection", "cmdi", "osexec", "oscommandinjection":
		return "rce"
	case "ssti", "serversidetemplateinjection":
		return "ssti"
	case "sqli", "sqlinjection", "blindsqli", "blindsqlinjection":
		return "sqli"
	default:
		return compact
	}
}

func normalizedBareOOBIP(raw string) (string, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || ip.Zone() != "" {
		return "", false
	}
	return ip.Unmap().String(), true
}

func normalizedOOBTargetHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// A bare IPv6 literal is not a URL authority: its last hextet is part of
	// the address, never a port. Canonicalize it before entering url.Parse.
	if ip, ok := normalizedBareOOBIP(raw); ok {
		return db.DomainKey(ip)
	}
	candidate := raw
	if !strings.Contains(candidate, "://") {
		candidate = "//" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || u.User != nil || u.Hostname() == "" {
		return ""
	}
	hostname := db.DomainKey(u.Hostname())
	if ip, ok := normalizedBareOOBIP(hostname); ok {
		hostname = ip
	}
	return hostname
}

func normalizedOOBTargetURL(raw string) (origin, endpoint string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.User != nil {
		return "", "", false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.User = nil
	u.Fragment = ""
	hostname := db.DomainKey(u.Hostname())
	if ip, ok := normalizedBareOOBIP(hostname); ok {
		hostname = ip
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	if port != "" {
		u.Host = net.JoinHostPort(hostname, port)
	}
	origin = u.Scheme + "://" + u.Host
	if u.Path == "/" && u.RawQuery == "" {
		u.Path = ""
	}
	return origin, u.String(), true
}

// oobTargetMatchesAssets uses the strongest identity available on each finding
// asset: normalized URL for endpoints, origin including effective port for
// services, and normalized host for domain/IP assets.
func oobTargetMatchesAssets(target string, assets []*db.Asset) bool {
	targetHost := normalizedOOBTargetHost(target)
	if targetHost == "" {
		return false
	}
	targetOrigin, targetURL, targetIsURL := normalizedOOBTargetURL(target)
	for _, asset := range assets {
		if asset == nil {
			continue
		}
		if asset.URL != "" {
			origin, endpoint, ok := normalizedOOBTargetURL(asset.URL)
			if ok && targetIsURL && ((asset.Type == "endpoint" && targetURL == endpoint) ||
				(asset.Type == "service" && targetOrigin == origin)) {
				return true
			}
			// Never fall back to a host-only match that would hide an endpoint,
			// scheme or port mismatch on a URL-bearing asset.
			continue
		}
		for _, value := range []string{asset.Domain, asset.IP} {
			if host := normalizedOOBTargetHost(value); host != "" && host == targetHost {
				return true
			}
		}
	}
	return false
}

// assessOOBCallbackVerification accepts only a persisted DNSLog observation
// correlated to this finding's task/allocation, producing intent, target asset,
// vulnerability class and durable one-finding claim. The request supplies refs,
// not proof content: report text, response quotes and PoE cannot substitute.
// No callback payload is copied into the result.
func (s *Server) assessOOBCallbackVerification(findingID int64, evidence *findingVerificationEvidence) findingVerificationAssessment {
	unverified := func(note string) findingVerificationAssessment {
		return findingVerificationAssessment{status: db.VerificationUnverified, note: note}
	}
	if evidence == nil || (evidence.ActivityID <= 0 && evidence.ActivityRef == "") || strings.TrimSpace(evidence.AllocationID) == "" {
		return unverified("oob_callback evidence requires positive activity_id and non-empty allocation_id")
	}
	if evidence.ActivityRef != "" || strings.HasPrefix(strings.TrimSpace(evidence.AllocationID), "oob_") {
		return s.assessBuiltInOOBCallbackVerification(findingID, evidence)
	}
	activity, findingTaskID, err := s.m.pg.FindingRecordedActivity(findingID, evidence.ActivityID)
	if err != nil {
		return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "recorded activity read error: " + err.Error()}
	}
	return s.assessRecordedOOBCallbackVerification(findingID, evidence, activity, findingTaskID)
}

// assessBuiltInOOBCallbackVerification resolves the actual Interaction fields
// recorded by the merged built-in oob package. A numeric activity_id denotes the
// suffix of its native "oob-N" ID; the wire form also accepts that full string.
// The durable projection participates in the ordinary one-finding claim without
// creating facts or execution work.
func (s *Server) assessBuiltInOOBCallbackVerification(findingID int64, evidence *findingVerificationEvidence) findingVerificationAssessment {
	unverified := func(note string) findingVerificationAssessment {
		return findingVerificationAssessment{status: db.VerificationUnverified, note: note}
	}
	if s == nil || s.m == nil || s.m.pg == nil || s.m.oob == nil || s.m.oob.store == nil {
		return unverified("built-in OOB callback store is unavailable")
	}
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "finding read error: " + err.Error()}
	}
	if finding == nil || finding.TaskID == nil || *finding.TaskID <= 0 {
		return unverified("finding not found")
	}
	taskID := *finding.TaskID
	taskKey := strconv.FormatInt(taskID, 10)
	interactionID := evidence.ActivityRef
	if interactionID == "" {
		interactionID = "oob-" + strconv.FormatInt(evidence.ActivityID, 10)
	}
	if !validBuiltinOOBInteractionID(interactionID) {
		return unverified("invalid built-in OOB interaction ID")
	}
	interactions := s.m.oob.store.Interactions(taskKey)
	selected := -1
	for i := range interactions {
		if interactions[i].ID == interactionID && interactions[i].TaskID == taskKey && interactions[i].Token == evidence.AllocationID {
			selected = i
			break
		}
	}
	if selected < 0 {
		return unverified("built-in OOB callback interaction not found in the finding task and allocation")
	}
	interaction := interactions[selected]
	if interaction.IntentID <= 0 || interaction.ProbeLabel == "" || interaction.OriginHost == "" ||
		interaction.OriginExchangeID == "" || interaction.OriginAmbiguous {
		return unverified("built-in OOB callback lacks exact, unambiguous origin and class correlation")
	}
	metadata := db.OOBCallbackActivityMetadata{
		Source: db.OOBCallbackSourceTarget, OOBCallback: true, TaskID: taskID, AllocationID: interaction.Token,
		IntentID: interaction.IntentID, Target: interaction.OriginHost, PayloadClass: interaction.ProbeLabel,
		InteractionID: interaction.ID, OriginExchangeID: interaction.OriginExchangeID, OriginHost: interaction.OriginHost,
		OriginMethod: interaction.OriginMethod, OriginTemplate: interaction.OriginTemplate, OriginAmbiguous: interaction.OriginAmbiguous,
	}
	metadataRaw, _ := json.Marshal(metadata)
	act := db.Activity{
		Worker: db.OOBCallbackToolBuiltin, Tool: db.OOBCallbackToolBuiltin, Kind: db.ActivityKindOOBCallback,
		ToolUseID: "builtin-oob:v1:" + taskKey + ":" + interaction.Token + ":" + interaction.ID,
		Summary:   "Built-in OOB callback observed", Metadata: metadataRaw,
	}
	act.NodeID = new(int64)
	*act.NodeID = interaction.IntentID
	activity, findingTaskID, err := s.m.pg.EnsureBuiltInOOBCallbackActivity(context.Background(), findingID, act)
	if err != nil {
		return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "built-in OOB activity recording error: " + err.Error()}
	}
	assessment := s.assessRecordedOOBCallbackVerification(findingID, evidence, activity, findingTaskID)
	if assessment.status != db.VerificationVerified {
		return assessment
	}
	if assessment.oobExpectation.CallbackMetadata != metadata {
		return unverified(db.ErrOOBCallbackCorrelationChanged.Error())
	}
	store := s.m.oob.store
	assessment.oobExpectation.SourceGuard = func() bool {
		for _, current := range store.Interactions(taskKey) {
			if current.ID == interaction.ID && current.TaskID == taskKey && current.Token == interaction.Token {
				return current == interaction
			}
		}
		return false
	}
	assessment.verifiedReference = "recorded built-in OOB callback interaction " + interaction.ID
	return assessment
}

func (s *Server) assessRecordedOOBCallbackVerification(findingID int64, evidence *findingVerificationEvidence, activity *db.Activity, findingTaskID int64) findingVerificationAssessment {
	unverified := func(note string) findingVerificationAssessment {
		return findingVerificationAssessment{status: db.VerificationUnverified, note: note}
	}
	if activity == nil {
		return unverified("OOB callback activity not found in the finding task or authorized linked scope")
	}
	if activity.IsError || activity.Worker != activity.Tool ||
		(activity.Tool != db.OOBCallbackToolDNSLog && activity.Tool != db.OOBCallbackToolBuiltin) {
		return unverified("referenced activity is not an observed DNSLog OOB callback")
	}
	var metadata db.OOBCallbackActivityMetadata
	if len(activity.Metadata) == 0 || json.Unmarshal(activity.Metadata, &metadata) != nil ||
		metadata.Source != db.OOBCallbackSourceTarget || !metadata.OOBCallback || strings.TrimSpace(metadata.AllocationID) == "" {
		return unverified("recorded activity has no verifiable DNSLog allocation linkage")
	}
	recordedTaskID := findingTaskID
	if activity.Inherited {
		recordedTaskID = activity.SourceTaskID
	}
	if recordedTaskID <= 0 || metadata.TaskID != recordedTaskID {
		return unverified("recorded OOB callback does not match its owning task")
	}
	switch activity.Kind {
	case db.ActivityKindOOBCallback:
		if metadata.LateCallback || metadata.ReviewStatus != "" || metadata.RecordedEventRef != "" || metadata.FindingVerificationRef != "" {
			return unverified("active OOB callback contains inconsistent late-review metadata")
		}
	case db.ActivityKindOOBCallbackReview:
		eventRef := db.DNSLogOOBActivityRef(activity.ID)
		if !metadata.LateCallback || metadata.ReviewStatus != "pending" ||
			metadata.RecordedEventRef != eventRef || metadata.FindingVerificationRef != eventRef {
			return unverified("late OOB callback has no valid server-recorded event reference")
		}
	default:
		return unverified("referenced activity is not an observed DNSLog OOB callback")
	}
	if metadata.AllocationID != evidence.AllocationID {
		return unverified("recorded OOB callback does not match allocation_id")
	}
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "finding read error: " + err.Error()}
	}
	correlation, err := s.m.pg.FindingOOBVerificationScope(findingID, activity.ID)
	if err != nil {
		return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "OOB correlation read error: " + err.Error()}
	}
	if finding == nil || correlation == nil {
		return unverified("finding not found")
	}
	if correlation.BoundFindingID > 0 && correlation.BoundFindingID != findingID {
		return unverified(db.ErrOOBCallbackAlreadyBound.Error())
	}
	if metadata.IntentID <= 0 || strings.TrimSpace(metadata.Target) == "" || strings.TrimSpace(metadata.PayloadClass) == "" {
		return unverified("recorded OOB callback has no complete finding correlation metadata")
	}
	if activity.NodeID == nil || *activity.NodeID != metadata.IntentID || len(correlation.IntentIDs) != 1 {
		return unverified("OOB callback verification requires consistent intent linkage and exactly one finding intent")
	}
	if correlation.IntentIDs[0] != metadata.IntentID {
		return unverified("recorded OOB callback does not match the finding's producing intent")
	}
	assets, err := s.m.pg.Assets().GetByIDs(finding.AssetIDs)
	if err != nil {
		return findingVerificationAssessment{status: db.VerificationNotAssessed, note: "finding target read error: " + err.Error()}
	}
	if !oobTargetMatchesAssets(metadata.Target, assets) {
		return unverified("recorded OOB callback target does not match the finding's affected assets")
	}
	if class := normalizedOOBVulnerabilityClass(finding.VulnClass); class == "" || class != normalizedOOBVulnerabilityClass(metadata.PayloadClass) {
		return unverified("recorded OOB callback vulnerability class does not match the finding")
	}
	assetIdentities := make([]db.FindingOOBVerificationAssetIdentity, 0, len(assets))
	for _, asset := range assets {
		if asset == nil {
			continue
		}
		assetIdentities = append(assetIdentities, db.FindingOOBVerificationAssetIdentity{
			ID: asset.ID, Type: asset.Type, Domain: asset.Domain, IP: asset.IP, URL: asset.URL,
		})
	}
	sort.Slice(assetIdentities, func(i, j int) bool { return assetIdentities[i].ID < assetIdentities[j].ID })
	return findingVerificationAssessment{
		status:        db.VerificationVerified,
		oobActivityID: activity.ID,
		oobExpectation: db.FindingOOBVerificationExpectation{
			CallbackTool:       activity.Tool,
			FindingVulnClass:   finding.VulnClass,
			FindingAssetIDs:    append([]int64(nil), finding.AssetIDs...),
			ProducingIntentIDs: append([]int64(nil), correlation.IntentIDs...),
			CallbackMetadata:   metadata,
			AssetIdentities:    assetIdentities,
		},
		verifiedReference: fmt.Sprintf("recorded OOB callback activity %d", activity.ID),
	}
}

// boundClaim is how one bound response may corroborate a quote.
type boundClaim struct {
	note           string   // reason the body (or its acknowledgement part) cannot corroborate
	outputs        []string // normalized eligible JSON members when restrictOutput is set
	restrictOutput bool     // mixed acknowledgement: only output fields may corroborate
}

// classifyBoundBody recognizes acknowledgements on an explicit callback
// endpoint and telemetry beacons wherever they are posted. Status codes and
// generic fields such as user or hostname alone are not a signal: normal
// resource creation and data disclosure can have both. A mixed callback
// response may verify from its output fields only; its acknowledgement text
// never corroborates a quote. A receipt status is a receipt even when the body
// is truncated or non-text.
func classifyBoundBody(snap db.TrafficEvidenceSnapshot, body boundBody) boundClaim {
	status := responseStatus(db.FindingTrafficBinding{Snapshot: snap})
	if db.CallbackReceipt(snap.URL, status) {
		return boundClaim{note: "a callback acknowledgement is receipt, not execution"}
	}
	if body.nonText {
		return boundClaim{}
	}
	// A truncated body can still hold a complete JSON object when padding
	// after it is what reached the read cap. Unmarshal decides whether the
	// retained text is complete; an incomplete one falls through to the
	// truncated-evidence verdict in assessBoundQuotes.
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(body.text), &obj) != nil || len(obj) == 0 {
		if db.CallbackPath(snap.URL) && startsJSONObject(body.text) {
			// A JSON object that does not parse is a partial one, and a
			// partial acknowledgement is still an acknowledgement: the target
			// chose this body, so its text cannot corroborate execution just
			// because the framing was cut short.
			return boundClaim{note: "callback response is an unreadable JSON object, not corroboration"}
		}
		return boundClaim{}
	}
	if beaconObject(obj) {
		return boundClaim{note: "a callback telemetry beacon identifies the operator, not target execution"}
	}
	if !db.CallbackPath(snap.URL) || !acknowledgementObject(obj) {
		return boundClaim{}
	}
	note := "a callback acknowledgement is receipt, not execution"
	outputs := outputFieldFragments(body.text)
	if len(outputs) == 0 {
		return boundClaim{note: note}
	}
	return boundClaim{note: note, outputs: outputs, restrictOutput: true}
}

// startsJSONObject reports whether the retained evidence text opens a JSON
// object, ignoring the whitespace normalization applied to evidence.
func startsJSONObject(text string) bool {
	return strings.HasPrefix(strings.TrimLeft(text, " \t\r\n"), "{")
}

// callbackClaim reports a reason the whole response is claim-only, empty when
// the body may corroborate a quote. A mixed acknowledgement/output response is
// not claim-only: classifyBoundBody restricts it to its output fields.
func callbackClaim(snap db.TrafficEvidenceSnapshot, body boundBody) string {
	cl := classifyBoundBody(snap, body)
	if cl.restrictOutput {
		return ""
	}
	return cl.note
}

// acknowledgementObject reports whether a callback JSON object carries an
// acknowledgement signal. Generic metadata such as message or status "ok"
// alone is not one.
func acknowledgementObject(obj map[string]json.RawMessage) bool {
	for key, raw := range obj {
		switch strings.ToLower(key) {
		case "received", "accepted", "acknowledged":
			var ack bool
			if json.Unmarshal(raw, &ack) == nil && ack {
				return true
			}
		case "status":
			var ack string
			if json.Unmarshal(raw, &ack) != nil {
				continue
			}
			switch strings.ToLower(ack) {
			case "received", "accepted", "acknowledged":
				return true
			}
		}
	}
	return false
}

// ackField reports whether a callback response field is acknowledgement or
// metadata rather than output.
func ackField(key string) bool {
	switch strings.ToLower(key) {
	case "received", "accepted", "acknowledged", "status", "ok", "success",
		"message", "msg", "id", "code", "timestamp", "time":
		return true
	}
	return false
}

// outputFieldFragments returns each non-acknowledgement top-level JSON member
// with its original key and syntax. Keeping members separate prevents a quote
// from matching across a synthetic join of unrelated fields.
func outputFieldFragments(text string) []string {
	dec := json.NewDecoder(strings.NewReader(text))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	var out []string
	for dec.More() {
		start := dec.InputOffset()
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil
		}
		if ackField(key) || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		fragment := normalizeEvidenceText(text[start:dec.InputOffset()])
		fragment = strings.TrimLeft(fragment, "{, ")
		if fragment != "" {
			out = append(out, fragment)
		}
	}
	return out
}

func responseStatus(b db.FindingTrafficBinding) int {
	return db.ResponseStatus(b.Snapshot.Status, b.Snapshot.RespHead)
}

// A beacon requires host, identity and workspace telemetry together plus an
// explicit command or parent-process signal. Environment fields may accompany
// a beacon but generic system information with env names alone is ordinary
// application data.
func beaconObject(obj map[string]json.RawMessage) bool {
	host, identity, location, signal := false, false, false, false
	for key := range obj {
		switch strings.ToLower(key) {
		case "host", "hostname":
			host = true
		case "user", "username":
			identity = true
		case "cwd", "pwd", "workdir":
			location = true
		case "parents", "parent", "ppid", "cmd":
			signal = true
		case "env", "env_names", "environment":
		default:
			return false
		}
	}
	return host && identity && location && signal
}

func quoteInBodies(nq string, bodies []boundBody) bool {
	for _, bb := range bodies {
		if bb.nonText || bb.truncated {
			continue
		}
		if bb.restrictOutput {
			if !strings.Contains(bb.text, nq) {
				continue
			}
			for _, output := range bb.outputs {
				if strings.Contains(output, nq) {
					return true
				}
			}
			continue
		}
		if bb.claimOnly != "" {
			continue
		}
		if strings.Contains(bb.text, nq) {
			return true
		}
	}
	return false
}

// shortQuote returns the first verificationNoteQuoteLen runes of the trimmed
// quote, for use in a note.
func shortQuote(q string) string {
	r := []rune(strings.TrimSpace(q))
	if len(r) > verificationNoteQuoteLen {
		r = r[:verificationNoteQuoteLen]
	}
	return string(r)
}

// seedFindingVerificationSchema adds optional verification properties to the
// update_finding_report schema of existing databases. Idempotent: a property is
// added only when the stored schema lacks it, and user edits are preserved.
func (s *Server) seedFindingVerificationSchema() {
	raw, err := json.Marshal(s.toolUpdateFindingReport().InputSchema())
	if err != nil {
		log.Printf("[verification] tool schema: %v", err)
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return
	}
	var properties map[string]json.RawMessage
	if err := json.Unmarshal(obj["properties"], &properties); err != nil {
		return
	}
	for _, name := range []string{"poe_level", "evidence_quotes", "verification_evidence"} {
		if len(properties[name]) == 0 {
			continue
		}
		_, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, "update_finding_report", name, string(properties[name]))
		if err != nil {
			log.Printf("[verification] upgrade update_finding_report.%s: %v", name, err)
		}
	}
}

// seedFindingEvidenceSchema adds the optional counterevidence /
// confidence_rationale / grants properties to the report_finding schema of existing
// databases (SeedTool is first-insert only, so without this the model would never
// see them). Idempotent: a property is added only when the stored schema lacks it,
// and user edits are preserved.
func (s *Server) seedFindingEvidenceSchema() {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "report_finding" {
			continue
		}
		raw, err := json.Marshal(seed.Schema)
		if err != nil {
			log.Printf("[evidence] report_finding schema: %v", err)
			return
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return
		}
		var properties map[string]json.RawMessage
		if err := json.Unmarshal(obj["properties"], &properties); err != nil {
			return
		}
		for _, name := range []string{"counterevidence", "confidence_rationale", "grants"} {
			if len(properties[name]) == 0 {
				continue
			}
			_, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, "report_finding", name, string(properties[name]))
			if err != nil {
				log.Printf("[evidence] upgrade report_finding.%s: %v", name, err)
			}
		}
		return
	}
}
