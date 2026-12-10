package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/validators"
)

// precheckReadCap bounds how much of the recorded request body is loaded for
// the replay: probes build on top of those bytes (8 MiB, the same order as
// the validator capture cap).
const precheckReadCap = 8 << 20

// precheckTimeout bounds the entire deterministic precheck. It runs inline on
// the retest start path, so an unresponsive target must not stall the HTTP
// handler or the conversation start.
const precheckTimeout = 90 * time.Second

// parseRequestHead converts a recorded raw request head block into replayable
// headers. When the first line is a request line ("GET /x HTTP/1.1") the
// standard parser handles it; multi-value headers keep all values under a
// canonical-case key. When http.ReadRequest rejects the block, plain
// "Name: value" lines are parsed instead, so malformed recordings degrade to
// fewer headers rather than killing the precheck.
func parseRequestHead(head string) map[string][]string {
	if strings.TrimSpace(head) == "" {
		return map[string][]string{}
	}
	buf := bytes.NewBufferString(strings.ReplaceAll(strings.ReplaceAll(head, "\r\n", "\n"), "\n", "\r\n"))
	req, err := http.ReadRequest(bufio.NewReader(buf))
	if err == nil {
		return req.Header
	}
	out := make(map[string][]string)
	for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			continue // request line or malformed line: no header here
		}
		key := http.CanonicalHeaderKey(name)
		out[key] = append(out[key], strings.TrimSpace(value))
	}
	return out
}

// pickProofBinding chooses the binding to replay: proof beats verification,
// which beats anything else; within one role the lower position wins.
func pickProofBinding(bs []db.FindingTrafficBinding) *db.FindingTrafficBinding {
	rank := func(role string) int {
		switch role {
		case "proof":
			return 3
		case "verification":
			return 2
		default:
			return 1
		}
	}
	best := -1
	for i := range bs {
		if best < 0 {
			best = i
			continue
		}
		br, rr := rank(bs[best].Role), rank(bs[i].Role)
		if rr > br || (rr == br && bs[i].Position < bs[best].Position) {
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	return &bs[best]
}

// pickSiblingBinding returns the access_control sibling binding (role="sibling") —
// the real neighbor object the validator replays under the proof's context. First
// by Position; nil when no sibling is bound (the validator then synthesizes id±1
// from the proof — the single-binding path). Paired bindings, onda-8 candidate.
func pickSiblingBinding(bs []db.FindingTrafficBinding) *db.FindingTrafficBinding {
	best := -1
	for i := range bs {
		if bs[i].Role != "sibling" {
			continue
		}
		if best < 0 || bs[i].Position < bs[best].Position {
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	return &bs[best]
}

// buildPrecheckSnap materializes the replayable Snapshot for one binding: method,
// URL, request headers, and the request body when it was stored as evidence.
func (s *Server) buildPrecheckSnap(b *db.FindingTrafficBinding) validators.Snapshot {
	snap := validators.Snapshot{Method: b.Snapshot.Method, URL: b.Snapshot.URL, Headers: parseRequestHead(b.Snapshot.ReqHead)}
	if b.Snapshot.ReqHash != "" {
		if bf, _, oerr := s.evidenceStore().OpenBody(b.Snapshot, "request"); oerr == nil {
			body, _ := io.ReadAll(io.LimitReader(bf, precheckReadCap))
			bf.Close()
			snap.Body = body
		}
	}
	return snap
}

// RunDeterministicPrecheck runs the deterministic probe for the finding's
// class over the replay of its bound request, records the verdict in the
// validation ledger and returns the short block that is embedded in the
// retester opening message. It returns "" for classes without a deterministic
// verifier.
//
// Pinned semantics (onda 2.4, relaxed for money in onda 7):
//   - no bound traffic, or a non-idempotent method, records an inconclusive
//     verdict and sends ZERO probe requests (replaying a POST is not
//     side-effect free) — EXCEPT the money class, whose double-spend/rounding
//     confirmations inherently need a mutating binding to reach the probe
//     (builder-check decision #1); the money probe itself still requires a
//     stable CleanReplay baseline;
//   - GET/HEAD go through c via CleanReplay plus the class probe;
//   - a record error still returns the rendered block together with the
//     error, so the conversation can start with the verdict even if the
//     ledger write failed.
func RunDeterministicPrecheck(ctx context.Context, c validators.Client, f *db.DBFinding, snap validators.Snapshot, record func(validators.ProbeResult) error, victim ...validators.Client) (string, error) {
	if f == nil {
		return "", nil
	}
	// R2 canary (XBOW-style): a declared canary token is the authoritative
	// boundary-leak check for IDOR / business-logic — recovered => Confirmed,
	// stable absence => Refuted. It supersedes the class heuristic when present.
	if strings.TrimSpace(f.Canary) != "" {
		res := validators.ValidateCanary(ctx, c, snap, validators.CanarySpec{Token: f.Canary})
		if res.Outcome == "" {
			res.Outcome = validators.Inconclusive
		}
		block := renderPrecheck(res)
		var recErr error
		if record != nil {
			recErr = record(res)
		}
		return block, recErr
	}
	canonical, ok := validators.MatchClass(f.VulnClass)
	if !ok {
		return "", nil
	}
	probe := validators.ForClass(canonical)
	if probe == nil {
		return "", nil
	}
	var res validators.ProbeResult
	switch {
	case snap.URL == "":
		res = validators.ProbeResult{Class: canonical, Outcome: validators.Inconclusive, Evidence: []string{"no bound traffic"}}
	case !isIdempotentMethod(snap.Method) && canonical != "money":
		res = validators.ProbeResult{Class: canonical, Outcome: validators.Inconclusive, Evidence: []string{"non-idempotent replay skipped"}}
	case canonical == "xss" && len(victim) > 0 && victim[0] != nil:
		// victim-goto (XBOW): a browser-backed Client supplied for the xss class
		// supersedes the wire reflection — real execution beats reflection. A nil
		// victim (no shared browser, or no task scope) falls through to the wire.
		res = validators.ValidateVictimGoto(ctx, victim[0], snap)
		// gotcha #3 fail-open: o browser é one-run-at-a-time — se um agent segura o
		// lease (ou o Chromium sumiu / o TLS quebrou / a página ficou instável), o
		// stage de browser não alcança veredito sozinho. Cai na reflexão de wire (a
		// validação determinística antiga) em vez de cravar inconclusivo. Confirmed /
		// Refuted firmes não são tocados; só o inconclusivo degrada.
		if res.Outcome == validators.Inconclusive {
			res = validators.ValidateXSS(ctx, c, snap)
		}
	default:
		res = probe(ctx, c, snap)
	}
	if res.Class == "" {
		res.Class = canonical
	}
	if res.Outcome == "" {
		res.Outcome = validators.Inconclusive
	}
	block := renderPrecheck(res)
	var recErr error
	if record != nil {
		recErr = record(res)
	}
	return block, recErr
}

// isIdempotentMethod reports whether replaying the method is side-effect
// free: only GET and HEAD are safe by construction.
func isIdempotentMethod(m string) bool {
	m = strings.ToUpper(strings.TrimSpace(m))
	return m == http.MethodGet || m == http.MethodHead
}

// renderPrecheck renders the ledger verdict as one embeddable line:
// DETERMINISTIC PRECHECK: outcome=<o> stable=<bool> [ evidence: <line | line> ].
func renderPrecheck(res validators.ProbeResult) string {
	out := fmt.Sprintf("DETERMINISTIC PRECHECK: outcome=%s stable=%t", res.Outcome, res.Stable)
	if n := len(res.Evidence); n > 0 {
		out += " evidence: " + strings.Join(res.Evidence, " | ")
	}
	return out
}

// findingPrecheckBlock runs the deterministic precheck for f (only classes
// with a deterministic verifier produce a block) and returns the text to
// append to the retester opening message, or "". Every failure is
// best-effort: logged, never fatal to the retest itself.
func (s *Server) findingPrecheckBlock(ctx context.Context, pg *db.DB, f *db.DBFinding) string {
	ctx, cancel := context.WithTimeout(ctx, precheckTimeout)
	defer cancel()
	ft, err := pg.GetFindingTraffic(ctx, f.ID)
	if err != nil {
		log.Printf("[validators] precheck finding=%d: %v", f.ID, err)
		return ""
	}
	var snap validators.Snapshot
	if b := pickProofBinding(ft.Bindings); b != nil {
		snap = s.buildPrecheckSnap(b)
	}
	// Paired bindings (access_control/IDOR): a worker-bound sibling object lets the
	// validator replay the REAL neighbor instead of synthesizing id±1 — any id shape
	// (GUID, slug) confirms. nil when no sibling is bound (the synthesize path).
	if sib := pickSiblingBinding(ft.Bindings); sib != nil {
		ps := s.buildPrecheckSnap(sib)
		snap.Paired = &ps
	}
	// victim-goto (XBOW, xss): when a shared browser is reachable and the finding
	// carries a task scope, hand a browser-backed Client to the precheck so the xss
	// class is verified by real execution, not wire reflection. nil otherwise — the
	// precheck falls back to the wire validator.
	var victim []validators.Client
	if s.browser != nil && f.TaskID != nil {
		victim = []validators.Client{&browserClient{
			eval:   s.browser,
			scope:  fmt.Sprintf("task-%d", *f.TaskID),
			proxy:  s.m.ProxyAddr(),
			caCert: s.m.ProxyCACert(),
			holder: fmt.Sprintf("victim/f%d", f.ID),
		}}
	}
	block, rerr := RunDeterministicPrecheck(ctx, validators.DirectClient(s.m.ProxyAddr()), f, snap, func(pr validators.ProbeResult) error {
		return pg.RecordFindingValidation(ctx, f.ID, pr)
	}, victim...)
	if rerr != nil {
		log.Printf("[validators] precheck finding=%d: %v", f.ID, rerr)
	}
	if block == "" {
		return ""
	}
	return "\n\n" + block
}
