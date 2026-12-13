package validators

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// victimMarker is injected into each injectable field by the victim-goto probe.
// Unlike xssMarker (whose PRESENCE in the body only proves reflection), the
// victim-goto marker's onerror sets a global that a headless browser evaluates
// after render — so the marker's EFFECT (window.__victim set) proves the payload
// actually EXECUTED in the page, not merely round-tripped into markup.
const (
	victimEffectVar   = "window.__victim"
	victimMarker      = `<img src=x onerror="` + victimEffectVar + `=1">`
	victimEffectToken = "1" // the value victimEffectVar takes when the onerror fires
)

// VictimEffectExpr is the JS expression a browser-backed Client evaluates to read
// the marker's effect. Exported so the server's browserClient reads the same
// variable victimMarker's onerror sets (kept in lockstep via victimEffectVar).
const VictimEffectExpr = victimEffectVar

// ValidateVictimGoto is the XBOW "victim-goto" stage: it re-executes a bound XSS
// request through a browser-backed Client (the victim actually loading the page)
// and turns "did the payload execute?" into a deterministic verdict on the
// existing finding_validations ledger. It is an OPTIONAL superseding stage for the
// xss class — the wire-level ValidateXSS stays registered in ForClass as the
// fallback when no browser is reachable — so the class registry is untouched, the
// same discipline the canary and paired bindings follow.
//
// Pinned semantics (mirror ValidateXSS, reflection swapped for execution):
//
//   - CleanReplay first; unstable baseline -> inconclusive (probes skipped).
//   - The baseline navigation attributes: a page whose own script already sets the
//     effect cannot attribute a probe's effect to the injected payload.
//   - The marker is appended to every query param (sorted) and to the first two
//     form-urlencoded fields, cut to the 6-probe cap (shared buildMarkerProbes).
//   - confirmed when the effect variable is set after a probe (the onerror fired,
//     the JS ran) and the baseline did not already set it.
//   - refuted when every probe settled, the baseline was stable, and the effect
//     never appeared — CSP / output encoding killed the vector, a definitive
//     negative, like the escaped-reflection refutation.
//   - inconclusive on transport failure, per-probe timeout, or budget exhaustion.
//
// The Client is the seam: unit tests pass a deterministic double that simulates
// the browser's effect; production passes a browser-backed Client whose Do()
// navigates and returns the evaluated effect as the capture body.
func ValidateVictimGoto(ctx context.Context, c Client, snap Snapshot) ProbeResult {
	res := ProbeResult{Class: "xss", Outcome: Inconclusive}
	start := time.Now()

	stable, ev := CleanReplay(ctx, c, snap)
	res.Stable = stable
	res.Evidence = append(res.Evidence, ev...)
	if !stable {
		res.Evidence = append(res.Evidence, "probes skipped: unstable baseline")
		return res
	}

	// Baseline attribution: a page that already fires the effect cannot attribute
	// a confirmed verdict to the injected probe.
	baseReq, err := requestFromSnapshot(ctx, snap)
	if err != nil {
		res.Evidence = append(res.Evidence, "baseline error: "+err.Error())
		return res
	}
	baseline, err := c.Do(ctx, baseReq)
	if err != nil {
		res.Evidence = append(res.Evidence, "baseline request error: "+err.Error())
		return res
	}
	baseHasEffect := effectFired(baseline.Body)

	probes := buildMarkerProbes(snap, victimMarker, xssProbeCap)
	if len(probes) == 0 {
		res.Evidence = append(res.Evidence, "no query/form field")
		return res
	}

	sawEffectUnattributed := false
	for _, p := range probes {
		if time.Since(start) >= xssTotalBudget {
			res.Evidence = append(res.Evidence, "probe budget exhausted")
			return res
		}
		pctx, cancel := context.WithTimeout(ctx, xssProbeTimeout)
		req, err := requestFromSnapshot(pctx, p.snap)
		var cap *Capture
		if err == nil {
			cap, err = c.Do(pctx, req)
		}
		cancel()
		if err != nil {
			res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s: %v", p.label, err))
			return res // transport failure -> inconclusive
		}
		if effectFired(cap.Body) {
			if baseHasEffect {
				sawEffectUnattributed = true // page already fires it: not our payload
				continue
			}
			res.Outcome = Confirmed
			res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s executed payload (effect fired in browser)", p.label))
			return res
		}
	}
	if sawEffectUnattributed {
		res.Evidence = append(res.Evidence, "effect present in baseline already (unattributable)")
	} else {
		res.Outcome = Refuted
		res.Evidence = append(res.Evidence, fmt.Sprintf("payload never executed across %d probes (CSP/encoding killed it)", len(probes)))
	}
	return res
}

// effectFired reports whether the evaluated effect variable came back set. The
// browser-backed Client returns the evaluated value as the capture body; the
// marker's onerror assigns "1", so a body of exactly that token means the JS ran.
// Empty / "undefined" / "<nil>" (the var was never set) = the payload did not run.
func effectFired(body []byte) bool {
	return strings.TrimSpace(string(body)) == victimEffectToken
}
