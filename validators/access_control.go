package validators

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Onda 7 T2 — the access_control class (BOLA/IDOR family). Pinned budget
// mirrors the ssrf class shape; single-binding synthesis per builder-check
// decision #3 (pickProofBinding hands the probe exactly one Snapshot, so the
// sibling object is ALWAYS synthesized from it).
const (
	acVariantCap   = 2
	acProbeTimeout = 3 * time.Second
	acTotalBudget  = 20 * time.Second
)

// lastNumSegRe matches a trailing numeric path segment ("/invoice/42",
// optionally slash-terminated). Query strings are stripped before matching.
var lastNumSegRe = regexp.MustCompile(`/(\d+)/?$`)

// ValidateAccessControl confirms or refutes a reported access-control finding
// on one captured request. Pinned semantics (onda 7):
//
//   - CleanReplay first; unstable baseline -> inconclusive (probes skipped).
//   - The LAST numeric segment of the path identifies the accessed object;
//     siblings (id+1, id-1, cut to acVariantCap) are replayed with the same
//     method/headers/body.
//   - confirmed when a sibling answers 2xx with a non-empty body: another
//     account's object was served without an ownership re-check.
//   - refuted when every sibling variant answers 401/403/404.
//   - inconclusive on any other status (5xx), transport failure, or when the
//     path carries no numeric id to swap.
//
// Heuristic limit (now widened): with a SINGLE binding the sibling is always
// synthesized (id±1), so targets whose ids are not trailing numbers (GUID, slug,
// opaque token) stay inconclusive and fall through to the LLM risk-gate (fail-open).
// When the worker binds a sibling object (snap.Paired), that real request is
// replayed under the proof's context instead — any id shape works. With no Paired
// binding the synthesis path below is unchanged.
func ValidateAccessControl(ctx context.Context, c Client, snap Snapshot) ProbeResult {
	res := ProbeResult{Class: "access_control", Outcome: Inconclusive}
	start := time.Now()

	// The sibling is replayed with the proof's headers (Cookie, Authorization):
	// never hand those to another origin.
	if snap.Paired != nil && !sameOrigin(snap.URL, snap.Paired.URL) {
		res.Evidence = append(res.Evidence, "paired sibling is on another origin than the proof: not replayed with the proof's credentials")
		return res
	}

	stable, ev := CleanReplay(ctx, c, snap)
	res.Stable = stable
	res.Evidence = append(res.Evidence, ev...)
	if !stable {
		res.Evidence = append(res.Evidence, "probes skipped: unstable baseline")
		return res
	}

	// Paired bindings (the onda-8 candidate, now wired): when the worker bound a
	// sibling object (snap.Paired), replay THAT real request under the proof's
	// context instead of synthesizing id±1. The sibling's URL is hit with the
	// proof's method/headers/body — "can the proof's session read the sibling
	// object?" — so a GUID/slug id confirms exactly like a numeric one.
	if snap.Paired != nil {
		pctx, cancel := context.WithTimeout(ctx, acProbeTimeout)
		req, err := requestFromSnapshot(pctx, Snapshot{Method: snap.Method, URL: snap.Paired.URL, Headers: snap.Headers, Body: snap.Body})
		var cap *Capture
		if err == nil {
			cap, err = c.Do(pctx, req)
		}
		cancel()
		if err != nil {
			res.Evidence = append(res.Evidence, "paired sibling request: "+err.Error())
			return res
		}
		switch {
		case cap.Status >= 200 && cap.Status < 300 && len(cap.Body) > 0:
			res.Outcome = Confirmed
			res.Evidence = append(res.Evidence, fmt.Sprintf("paired sibling %s served %d with %d bytes under the proof's context — cross-account object without ownership re-check", snap.Paired.URL, cap.Status, len(cap.Body)))
			return res
		case cap.Status == http.StatusUnauthorized || cap.Status == http.StatusForbidden || cap.Status == http.StatusNotFound:
			res.Outcome = Refuted
			res.Evidence = append(res.Evidence, fmt.Sprintf("paired sibling %s denied (%d) — boundary held", snap.Paired.URL, cap.Status))
			return res
		default:
			res.Evidence = append(res.Evidence, fmt.Sprintf("paired sibling %s answered %d — neither leak nor clean denial", snap.Paired.URL, cap.Status))
			return res
		}
	}

	pathOnly := snap.URL
	if i := strings.IndexByte(pathOnly, '?'); i >= 0 {
		pathOnly = pathOnly[:i]
	}
	mi := lastNumSegRe.FindStringSubmatchIndex(pathOnly)
	if mi == nil {
		res.Evidence = append(res.Evidence, "no numeric id segment in the path — nothing to swap")
		return res
	}
	id, cerr := strconv.Atoi(pathOnly[mi[2]:mi[3]])
	if cerr != nil {
		res.Evidence = append(res.Evidence, "numeric id segment out of range: "+pathOnly[mi[2]:mi[3]])
		return res
	}
	// Rebuild by INDEX, not Replace: repeated segments ("/42/sub/42") would
	// otherwise mutate the wrong occurrence.
	rest := snap.URL[len(pathOnly):] // query+fragment ("" when absent)

	type variant struct {
		id    int
		label string
	}
	variants := make([]variant, 0, acVariantCap)
	for _, cand := range []int{id + 1, id - 1} {
		if cand > 0 {
			variants = append(variants, variant{id: cand, label: fmt.Sprintf("/%d", cand)})
			if len(variants) >= acVariantCap {
				break
			}
		}
	}
	if len(variants) == 0 {
		res.Evidence = append(res.Evidence, "no positive sibling ids to probe")
		return res
	}

	denied := 0
	for _, v := range variants {
		if time.Since(start) >= acTotalBudget {
			res.Evidence = append(res.Evidence, "probe budget exhausted")
			return res
		}
		psnap := Snapshot{Method: snap.Method, URL: pathOnly[:mi[0]] + v.label + pathOnly[mi[1]:] + rest, Headers: snap.Headers, Body: snap.Body}
		pctx, cancel := context.WithTimeout(ctx, acProbeTimeout)
		req, err := requestFromSnapshot(pctx, psnap)
		var cap *Capture
		if err == nil {
			cap, err = c.Do(pctx, req)
		}
		cancel()
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				res.Evidence = append(res.Evidence, fmt.Sprintf("sibling %s: hung past the %s timeout", v.label, acProbeTimeout))
			} else {
				res.Evidence = append(res.Evidence, fmt.Sprintf("sibling %s: %v", v.label, err))
			}
			return res // inconclusive
		}
		switch {
		case cap.Status >= 200 && cap.Status < 300 && len(cap.Body) > 0:
			res.Outcome = Confirmed
			res.Evidence = append(res.Evidence, fmt.Sprintf("sibling %s served %d with %d bytes — cross-account object without ownership re-check", v.label, cap.Status, len(cap.Body)))
			return res
		case cap.Status == http.StatusUnauthorized || cap.Status == http.StatusForbidden || cap.Status == http.StatusNotFound:
			denied++
			res.Evidence = append(res.Evidence, fmt.Sprintf("sibling %s denied (%d)", v.label, cap.Status))
		default:
			res.Evidence = append(res.Evidence, fmt.Sprintf("sibling %s answered %d — neither leak nor clean denial", v.label, cap.Status))
			return res // inconclusive: ambiguous contract
		}
	}
	if denied == len(variants) {
		res.Outcome = Refuted
		res.Evidence = append(res.Evidence, fmt.Sprintf("every sibling variant denied (%d/%d)", denied, len(variants)))
	}
	return res
}

// sameOrigin reports whether two absolute URLs share scheme and host:port.
func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil && ua.Host != "" &&
		strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}
