package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// This file is the A1 proof engine. It evaluates structured assertions against
// immutable bound traffic snapshots and returns a machine verdict. It is pure
// apart from the injected dnslog receipt lookup, so verdicts can be unit-tested
// without a database and recomputed deterministically on bind, report, retest
// and export.

type assertionEvidence struct {
	// snapshots and bodies are keyed by both snapshot ID and source traffic ID.
	snapshots map[string]db.TrafficEvidenceSnapshot
	bodies    map[string]boundBody
	// dnslogHit is nil when no self-hosted OAST receipt store is available;
	// a nil lookup makes dnslog_hit fail closed.
	dnslogHit func(correlationID, uniqueID string) bool
}

func newAssertionEvidence() assertionEvidence {
	return assertionEvidence{
		snapshots: make(map[string]db.TrafficEvidenceSnapshot),
		bodies:    make(map[string]boundBody),
	}
}

// buildAssertionEvidence loads every bound snapshot through the evidence store
// and wires the DNSLog receipt lookup to the owning task. It reads all bindings,
// not just proof/verification ones, so a baseline assertion can be checked too.
func (s *Server) buildAssertionEvidence(ctx context.Context, finding *db.DBFinding, bindings []db.FindingTrafficBinding) (assertionEvidence, error) {
	ev := newAssertionEvidence()
	store := s.evidenceStore()
	for _, b := range bindings {
		snap := b.Snapshot
		bb, err := readBoundResponse(store, snap)
		if err != nil {
			return ev, fmt.Errorf("snapshot %s: %w", snap.ID, err)
		}
		for _, key := range []string{snap.ID, snap.SourceTrafficID} {
			if key == "" {
				continue
			}
			ev.snapshots[key] = snap
			ev.bodies[key] = bb
		}
	}
	if finding != nil && finding.TaskID != nil {
		owner := fmt.Sprintf("task:%d", *finding.TaskID)
		ev.dnslogHit = func(correlationID, uniqueID string) bool {
			ok, err := s.m.pg.DNSLogHitExists(ctx, owner, correlationID, uniqueID)
			return err == nil && ok
		}
	}
	return ev, nil
}

func (ev assertionEvidence) snapshot(id string) (db.TrafficEvidenceSnapshot, bool) {
	snap, ok := ev.snapshots[id]
	return snap, ok
}

func (ev assertionEvidence) body(id string) (boundBody, bool) {
	bb, ok := ev.bodies[id]
	return bb, ok
}

// evaluateFindingAssertions returns the machine verdict, a note explaining any
// failure, the derived POE level, and the per-assertion outcomes to persist.
// Verification requires one passing assertion in each of baseline, proof and
// verification. Supporting assertions are evaluated and reported but do not
// gate the verdict.
func evaluateFindingAssertions(assertions []db.FindingAssertion, ev assertionEvidence) (status, note string, poe int, outcomes map[int64]db.AssertionOutcome) {
	outcomes = make(map[int64]db.AssertionOutcome, len(assertions))
	if len(assertions) == 0 {
		return "", "", 0, outcomes
	}
	var failed, errored []string
	passedRoles := make(map[string]bool)
	strongest := 0
	for _, a := range assertions {
		out, strength := evaluateAssertion(a, ev, 0)
		outcomes[a.ID] = out
		label := fmt.Sprintf("%s/%s#%d", a.Role, a.Kind, a.ID)
		if out.Pass {
			passedRoles[a.Role] = true
			if (a.Role == "proof" || a.Role == "verification") && strength > strongest {
				strongest = strength
			}
			continue
		}
		// "supporting" is optional evidence: record the outcome so the UI can
		// show it, but never let it gate or downgrade the machine verdict.
		if a.Role == "supporting" {
			continue
		}
		detail := out.Detail
		if detail == "" {
			detail = "assertion did not pass"
		}
		if strings.HasPrefix(detail, "evaluator error:") {
			errored = append(errored, label+": "+detail)
		} else {
			failed = append(failed, label+": "+detail)
		}
	}
	if len(errored) > 0 {
		return db.VerificationNotAssessed, truncateVerificationNote("assertion evaluation error: " + strings.Join(errored, "; ")), 0, outcomes
	}
	for _, role := range []string{"baseline", "proof", "verification"} {
		if !passedRoles[role] {
			failed = append(failed, "no passing "+role+" assertion")
		}
	}
	if len(failed) > 0 {
		return db.VerificationUnverified, truncateVerificationNote(strings.Join(failed, "; ")), 0, outcomes
	}
	// Assertions, not the agent's POE claim, set the machine level. A class with
	// a data-bearing or independent-callback assertion reaches L4; the three-run
	// structure alone is L3.
	poe = 3
	if strongest >= 3 {
		poe = 4
	}
	return db.VerificationVerified, "", poe, outcomes
}

// evaluateAssertion evaluates one assertion. depth guards recursive not_match
// specs so a stored spec cannot make the server recurse without bound.
func evaluateAssertion(a db.FindingAssertion, ev assertionEvidence, depth int) (out db.AssertionOutcome, strength int) {
	if depth > 4 {
		return db.AssertionOutcome{Detail: "evaluator error: not_match nesting too deep"}, 0
	}
	switch a.Kind {
	case "http_status":
		expected, ok := specInts(a.Spec, "expected")
		if !ok {
			return fail("evaluator error: http_status needs an expected status"), 0
		}
		snap, ok := ev.snapshot(a.TrafficID)
		if !ok {
			return fail("traffic not found: " + a.TrafficID), 0
		}
		for _, want := range expected {
			if snap.Status == want {
				return pass(fmt.Sprintf("status %d", snap.Status)), 1
			}
		}
		return fail(fmt.Sprintf("status %d, want %v", snap.Status, expected)), 1
	case "header_match":
		name, value, regex := specString(a.Spec, "name"), specString(a.Spec, "value"), specString(a.Spec, "regex")
		if name == "" || (value == "" && regex == "") {
			return fail("evaluator error: header_match needs name and value or regex"), 0
		}
		snap, ok := ev.snapshot(a.TrafficID)
		if !ok {
			return fail("traffic not found: " + a.TrafficID), 0
		}
		got := parseResponseHeaders(snap.RespHead).Get(name)
		if got == "" {
			return fail("header " + name + " absent"), 1
		}
		if value != "" && got != value {
			return fail(fmt.Sprintf("header %s = %q, want %q", name, got, value)), 1
		}
		if regex != "" {
			re, err := regexp.Compile(regex)
			if err != nil {
				return fail("evaluator error: invalid header regex: " + err.Error()), 0
			}
			if !re.MatchString(got) {
				return fail(fmt.Sprintf("header %s = %q, does not match %q", name, got, regex)), 1
			}
		}
		return pass(fmt.Sprintf("header %s matched", name)), 1
	case "body_regex":
		pattern := specString(a.Spec, "pattern")
		if pattern == "" {
			return fail("evaluator error: body_regex needs pattern"), 0
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fail("evaluator error: invalid body regex: " + err.Error()), 0
		}
		bb, ok := ev.body(a.TrafficID)
		if !ok {
			return fail("traffic not found: " + a.TrafficID), 0
		}
		if bb.nonText {
			return fail("bound body is non-text"), 1
		}
		if bb.truncated {
			return fail("bound body truncated before the pattern could be checked"), 1
		}
		if !re.MatchString(bb.text) {
			return fail("body pattern not found: " + shortQuote(pattern)), 1
		}
		return pass("body pattern found"), 1
	case "body_quote":
		quote := specString(a.Spec, "quote")
		if quote == "" {
			// Accept the legacy evidence_quotes field name as well, so an A1
			// spec can be derived mechanically from an existing S1 quote.
			quote = specString(a.Spec, "text")
		}
		nq := normalizeEvidenceText(quote)
		if len([]rune(nq)) < verificationMinQuoteRunes {
			return fail("evaluator error: body_quote is too short"), 0
		}
		bb, ok := ev.body(a.TrafficID)
		if !ok {
			return fail("traffic not found: " + a.TrafficID), 0
		}
		if bb.nonText || bb.truncated || !quoteInBodies(nq, []boundBody{bb}) {
			return fail("quote not found in bound body: " + shortQuote(quote)), 2
		}
		return pass("quote found verbatim in bound body"), 2
	case "not_match":
		var wrapper struct {
			Kind      string          `json:"kind"`
			TrafficID string          `json:"traffic_id"`
			Spec      json.RawMessage `json:"spec"`
		}
		if err := json.Unmarshal(a.Spec, &wrapper); err != nil || wrapper.Kind == "" {
			return fail("evaluator error: not_match needs kind and spec"), 0
		}
		inner := db.FindingAssertion{ID: a.ID, Role: a.Role, Kind: wrapper.Kind, TrafficID: wrapper.TrafficID, Spec: wrapper.Spec}
		if inner.TrafficID == "" {
			inner.TrafficID = a.TrafficID
		}
		result, strength := evaluateAssertion(inner, ev, depth+1)
		if strings.HasPrefix(result.Detail, "evaluator error:") {
			return result, 0
		}
		if result.Pass {
			return fail("negative control matched the positive assertion: " + result.Detail), strength
		}
		return pass("negative control did not match: " + result.Detail), strength + 1
	case "diff_identity_assert":
		baselineID := specString(a.Spec, "baseline_traffic_id")
		comparisonID := specString(a.Spec, "comparison_traffic_id")
		if comparisonID == "" {
			comparisonID = a.TrafficID
		}
		if baselineID == "" || comparisonID == "" || baselineID == comparisonID {
			return fail("evaluator error: diff_identity_assert needs two different traffic ids"), 0
		}
		base, ok1 := ev.snapshot(baselineID)
		cmp, ok2 := ev.snapshot(comparisonID)
		baseBody, ok3 := ev.body(baselineID)
		cmpBody, ok4 := ev.body(comparisonID)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return fail("traffic not found for identity diff"), 0
		}
		expectCredentials := specString(a.Spec, "expect_credentials")
		if expectCredentials == "" {
			expectCredentials = "different"
		}
		baseAuth, cmpAuth := requestCredentials(base.ReqHead), requestCredentials(cmp.ReqHead)
		switch expectCredentials {
		case "different":
			if baseAuth == "" || cmpAuth == "" || baseAuth == cmpAuth {
				return fail("identity diff requires two distinct, non-empty principals"), 3
			}
		case "same":
			if baseAuth != cmpAuth {
				return fail("identity diff expected the same principal"), 3
			}
		case "any":
		default:
			return fail("evaluator error: invalid expect_credentials " + expectCredentials), 0
		}
		if want, ok := specInt(a.Spec, "expect_status"); ok && cmp.Status != want {
			return fail(fmt.Sprintf("comparison status %d, want %d", cmp.Status, want)), 3
		}
		if specBool(a.Spec, "expect_body_equal") && baseBody.text != cmpBody.text {
			return fail("identity diff expected equal bodies, they differ"), 3
		}
		return pass("identity diff matched across principals"), 3
	case "json_path":
		path := specString(a.Spec, "path")
		if path == "" {
			return fail("evaluator error: json_path needs path"), 0
		}
		bb, ok := ev.body(a.TrafficID)
		if !ok {
			return fail("traffic not found: " + a.TrafficID), 0
		}
		if bb.nonText || bb.truncated {
			return fail("bound body is not a fully readable JSON document"), 3
		}
		got, ok := jsonPathValue([]byte(bb.text), path)
		if !ok {
			return fail("json path not found: " + shortQuote(path)), 3
		}
		want, hasWant := specRaw(a.Spec, "expected")
		if hasWant && !jsonValuesEqual(got, want) {
			return fail(fmt.Sprintf("json path %s = %v, want %s", path, got, string(want))), 3
		}
		return pass(fmt.Sprintf("json path %s = %v", path, got)), 3
	case "cors_headers":
		snap, ok := ev.snapshot(a.TrafficID)
		if !ok {
			return fail("traffic not found: " + a.TrafficID), 0
		}
		if err := db.ValidateCORSProofHeads(snap.ReqHead, snap.RespHead); err != nil {
			return fail("CORS proof validation failed: " + err.Error()), 3
		}
		return pass("CORS headers validated"), 3
	case "dnslog_hit":
		correlationID := specString(a.Spec, "correlation_id")
		uniqueID := specString(a.Spec, "unique_id")
		if correlationID == "" || uniqueID == "" {
			return fail("evaluator error: dnslog_hit needs correlation_id and unique_id"), 0
		}
		if ev.dnslogHit == nil || !ev.dnslogHit(correlationID, uniqueID) {
			return fail("no recorded DNSLog receipt for " + shortQuote(uniqueID)), 3
		}
		return pass("DNSLog callback receipt found"), 3
	default:
		return fail("evaluator error: unknown assertion kind " + a.Kind), 0
	}
}

func pass(detail string) db.AssertionOutcome {
	return db.AssertionOutcome{Pass: true, Detail: detail}
}

func fail(detail string) db.AssertionOutcome {
	return db.AssertionOutcome{Detail: detail}
}

// truncateVerificationNote bounds the stored note without cutting a UTF-8 rune.
func truncateVerificationNote(s string) string {
	const limit = 1600
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "…"
}

func specRaw(spec json.RawMessage, key string) (json.RawMessage, bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(spec, &obj) != nil {
		return nil, false
	}
	v, ok := obj[key]
	return v, ok
}

func specString(spec json.RawMessage, key string) string {
	raw, ok := specRaw(spec, key)
	if !ok {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func specBool(spec json.RawMessage, key string) bool {
	raw, ok := specRaw(spec, key)
	if !ok {
		return false
	}
	var b bool
	return json.Unmarshal(raw, &b) == nil && b
}

func specInt(spec json.RawMessage, key string) (int, bool) {
	values, ok := specInts(spec, key)
	if !ok || len(values) != 1 {
		return 0, false
	}
	return values[0], true
}

func specInts(spec json.RawMessage, key string) ([]int, bool) {
	raw, ok := specRaw(spec, key)
	if !ok {
		return nil, false
	}
	var one int
	if json.Unmarshal(raw, &one) == nil {
		return []int{one}, true
	}
	var many []int
	if json.Unmarshal(raw, &many) == nil && len(many) > 0 {
		return many, true
	}
	return nil, false
}

// parseResponseHeaders reads the stored status line + header block. Snapshots
// come from the recording proxy and may use LF only, hence the manual parser
// instead of http.ReadResponse.
func parseResponseHeaders(head string) http.Header {
	out := make(http.Header)
	for line := range strings.SplitSeq(head, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "HTTP/") {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if ok {
			out.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		}
	}
	return out
}

// requestCredentials is a stable representation of a principal's auth material.
// Raw secrets never leave the snapshot: only a truncated SHA-256 hex prefix is
// compared, so two different tokens or cookies are distinguishable without
// echoing credential bytes into an assertion note.
func requestCredentials(reqHead string) string {
	h := parseResponseHeaders(reqHead)
	parts := []string{}
	for _, name := range []string{"Authorization", "Cookie"} {
		if v := h.Get(name); v != "" {
			sum := sha256.Sum256([]byte(v))
			parts = append(parts, name+"="+hex.EncodeToString(sum[:])[:16])
		}
	}
	return strings.Join(parts, ";")
}

func jsonValuesEqual(a, b json.RawMessage) bool {
	var av, bv any
	da := json.NewDecoder(strings.NewReader(string(a)))
	da.UseNumber()
	db := json.NewDecoder(strings.NewReader(string(b)))
	db.UseNumber()
	if da.Decode(&av) != nil || db.Decode(&bv) != nil {
		return false
	}
	if as, ok := av.(string); ok {
		if bs, ok := bv.(string); ok {
			return as == bs
		}
	}
	ea, _ := json.Marshal(av)
	eb, _ := json.Marshal(bv)
	return string(ea) == string(eb)
}

func jsonPathValue(raw []byte, path string) (json.RawMessage, bool) {
	segments, ok := parseJSONPath(path)
	if !ok {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var current any
	if dec.Decode(&current) != nil {
		return nil, false
	}
	for _, segment := range segments {
		switch node := current.(type) {
		case map[string]any:
			current, ok = node[segment]
		case []any:
			i, err := strconv.Atoi(segment)
			if err != nil || i < 0 || i >= len(node) {
				return nil, false
			}
			current = node[i]
		default:
			return nil, false
		}
		if !ok {
			return nil, false
		}
	}
	out, err := json.Marshal(current)
	return out, err == nil
}

func parseJSONPath(path string) ([]string, bool) {
	if path == "" || path == "$" || !strings.HasPrefix(path, "$") {
		return nil, false
	}
	rest := path[1:]
	var out []string
	for rest != "" {
		switch rest[0] {
		case '.':
			rest = rest[1:]
			end := strings.IndexAny(rest, ".[")
			if end < 0 {
				end = len(rest)
			}
			if end == 0 {
				return nil, false
			}
			out = append(out, rest[:end])
			rest = rest[end:]
		case '[':
			end := strings.IndexByte(rest, ']')
			if end < 1 {
				return nil, false
			}
			out = append(out, strings.Trim(rest[1:end], `"'`))
			rest = rest[end+1:]
		default:
			return nil, false
		}
	}
	return out, len(out) > 0
}
