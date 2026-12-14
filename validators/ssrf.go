package validators

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"time"
)

// Pinned probe budget: same rules as the SQLi class (Task 3).
const (
	ssrfProbeCap     = 6
	ssrfProbeTimeout = 3 * time.Second
	ssrfTotalBudget  = 20 * time.Second

	// ssrfLatencyFloor keeps sub-millisecond baselines from making the 2x rule
	// noise-sensitive: the measured delta must beat BOTH 2x the baseline and
	// this absolute floor.
	ssrfLatencyFloor = 50 * time.Millisecond
)

// ssrfBlackhole is an RFC-1918 address no sane application can resolve quickly:
// a target that fetches it server-side stalls until its own fetch times out,
// which is what the latency delta / probe timeout observe.
const ssrfBlackhole = "http://10.255.255.1:81/"

// ssrfParamRe selects the parameters whose value the application fetches.
var ssrfParamRe = regexp.MustCompile(`(?i)(url|link|href|redirect|src)`)

// ValidateSSRF confirms or refutes a reported SSRF on one captured request.
// Pinned semantics (onda 2.4, documented heuristic):
//
//   - CleanReplay first; unstable baseline -> inconclusive (probes skipped).
//   - Every URL-like query param (and the first two form fields) is pointed
//     at the blackhole, cut to the 6-probe cap.
//   - confirmed when a probe response arrives with a latency delta >= max(2x
//     baseline, 50ms), OR when the probe itself times out and the timeout
//     minus the baseline already meets that threshold — for SSRF a hung probe
//     IS the signal (the target waited on the remote fetch), unless the
//     target is that slow anyway (then inconclusive).
//   - redirects are never followed (see DirectClient): an open redirect to
//     the blackhole is not SSRF, and the validator must not dial it.
//   - identical fast responses across all probes -> refuted.
//
// Documented heuristic: a target that validates or rate-limits the parameter
// before fetching stays invisible; the independent retester weighs that risk.
func ValidateSSRF(ctx context.Context, c Client, snap Snapshot) ProbeResult {
	res := ProbeResult{Class: "ssrf", Outcome: Inconclusive}
	start := time.Now()

	stable, ev := CleanReplay(ctx, c, snap)
	res.Stable = stable
	res.Evidence = append(res.Evidence, ev...)
	if !stable {
		res.Evidence = append(res.Evidence, "probes skipped: unstable baseline")
		return res
	}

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

	probes := buildSSRFProbes(snap)
	if len(probes) == 0 {
		res.Evidence = append(res.Evidence, "no url-like parameter")
		return res
	}

	threshold := max(2*baseline.Latency, ssrfLatencyFloor)
	for _, p := range probes {
		if time.Since(start) >= ssrfTotalBudget {
			res.Evidence = append(res.Evidence, "probe budget exhausted")
			return res
		}
		pctx, cancel := context.WithTimeout(ctx, ssrfProbeTimeout)
		req, err := requestFromSnapshot(pctx, p.snap)
		var cap *Capture
		if err == nil {
			cap, err = c.Do(pctx, req)
		}
		cancel()
		if err != nil {
			// A hang proves at least timeout-baseline of delta: it confirms only
			// when that margin alone already satisfies the latency rule.
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil && ssrfProbeTimeout-baseline.Latency >= threshold {
				res.Outcome = Confirmed
				res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s: blackhole fetch hung past the %s probe timeout (baseline %dms)", p.label, ssrfProbeTimeout, baseline.Latency.Milliseconds()))
				return res
			}
			res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s: %v (baseline %dms)", p.label, err, baseline.Latency.Milliseconds()))
			return res // other failure, or a timeout too close to the baseline -> inconclusive
		}
		delta := cap.Latency - baseline.Latency
		if delta >= threshold {
			res.Outcome = Confirmed
			res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s: latency +%dms vs baseline %dms", p.label, delta.Milliseconds(), baseline.Latency.Milliseconds()))
			return res
		}
	}
	res.Outcome = Refuted
	res.Evidence = append(res.Evidence, fmt.Sprintf("no latency delta across %d probes", len(probes)))
	return res
}

// buildSSRFProbes points every URL-like query param (sorted) and the first two
// form fields at the blackhole, replacing the whole value — concatenating a
// URL onto an existing one would corrupt it. Cut to the hard cap.
func buildSSRFProbes(snap Snapshot) []sqliProbe {
	u, err := url.Parse(snap.URL)
	if err != nil {
		return nil
	}
	query := cloneValues(u.Query())
	formNames, form, hasForm := formFields(snap, 2)

	var out []sqliProbe
	addProbe := func(label string, onForm bool, name string) {
		q := cloneValues(query)
		var f url.Values
		if hasForm {
			f = cloneValues(form)
		}
		if onForm {
			f.Set(name, ssrfBlackhole)
		} else {
			q.Set(name, ssrfBlackhole)
		}
		nu := *u
		nu.RawQuery = q.Encode()
		ns := Snapshot{Method: snap.Method, URL: nu.String(), Headers: snap.Headers}
		if f != nil {
			ns.Body = []byte(f.Encode())
		} else {
			ns.Body = snap.Body
		}
		out = append(out, sqliProbe{label: label, snap: ns})
	}

	for _, n := range sortedKeys(query) {
		if ssrfParamRe.MatchString(n) {
			addProbe(n+"->blackhole", false, n)
		}
	}
	for _, n := range formNames {
		if ssrfParamRe.MatchString(n) {
			addProbe("form:"+n+"->blackhole", true, n)
		}
	}
	if len(out) > ssrfProbeCap {
		out = out[:ssrfProbeCap]
	}
	return out
}
