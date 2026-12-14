package validators

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"time"
)

// Pinned probe budget: same rules as the SQLi class (Task 3).
const (
	xssProbeCap     = 6
	xssProbeTimeout = 3 * time.Second
	xssTotalBudget  = 20 * time.Second
)

// xssMarker is appended to each injectable field: its presence in the response
// UNESCAPED proves the value round-tripped into markup as-is. xssEscapedMarker
// is the strong negative: reflected through HTML escaping, so the vector is
// neutralized by output encoding.
const (
	xssMarker        = `<img src=x onerror=axcvx>`
	xssEscapedMarker = `&lt;img src=x onerror=`

	xssNoReflection = "payload never reflected"
)

// ValidateXSS confirms or refutes a reported XSS on one captured request.
// Pinned semantics (onda 2.4):
//
//   - CleanReplay first; unstable baseline -> inconclusive (probes skipped).
//   - The payload is appended to every query param (sorted) and to the first
//     two form-urlencoded fields, cut to the 6-probe cap.
//   - confirmed on an unescaped reflection of the full payload.
//   - an escaped reflection (&lt;img ...) neutralizes THAT field only: the
//     other fields are still probed, and the result is refuted only when no
//     probe reflected raw.
//   - neither raw nor escaped reflection across all probes -> inconclusive:
//     non-reflected storage is how DOM XSS looks from the wire (documented
//     limitation — the retester weighs that risk).
func ValidateXSS(ctx context.Context, c Client, snap Snapshot) ProbeResult {
	res := ProbeResult{Class: "xss", Outcome: Inconclusive}
	start := time.Now()

	stable, ev := CleanReplay(ctx, c, snap)
	res.Stable = stable
	res.Evidence = append(res.Evidence, ev...)
	if !stable {
		res.Evidence = append(res.Evidence, "probes skipped: unstable baseline")
		return res
	}

	// The baseline answers too: a page that already carries the marker cannot
	// attribute a raw reflection to the injected probe.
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
	baseHasMarker := bytes.Contains(baseline.Body, []byte(xssMarker))

	probes := buildMarkerProbes(snap, xssMarker, xssProbeCap)
	if len(probes) == 0 {
		res.Evidence = append(res.Evidence, "no query/form field")
		return res
	}

	sawRawUnattributed, escapedIn := false, ""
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
		switch {
		case bytes.Contains(cap.Body, []byte(xssMarker)):
			if baseHasMarker {
				sawRawUnattributed = true // page already carries the marker: not our reflection
				continue
			}
			res.Outcome = Confirmed
			res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s reflected payload unescaped", p.label))
			return res
		case bytes.Contains(cap.Body, []byte(xssEscapedMarker)) && escapedIn == "":
			escapedIn = p.label
		}
	}
	if escapedIn != "" && !sawRawUnattributed {
		res.Outcome = Refuted
		res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s reflected but html-escaped (&lt;img); no probe reflected raw", escapedIn))
		return res
	}
	if sawRawUnattributed {
		res.Evidence = append(res.Evidence, "raw reflection present in baseline already (unattributable)")
	} else {
		res.Evidence = append(res.Evidence, fmt.Sprintf("%s across %d probes", xssNoReflection, len(probes)))
	}
	return res
}

// buildMarkerProbes appends one fixed payload to every query param (sorted)
// and to the first two form-urlencoded fields, cut to cap. Shared by the
// reflection-based classes (XSS, SSTI).
func buildMarkerProbes(snap Snapshot, payload string, cap int) []sqliProbe {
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
			f.Set(name, f.Get(name)+payload)
		} else {
			q.Set(name, q.Get(name)+payload)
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
		addProbe(n+"+payload", false, n)
	}
	for _, n := range formNames {
		addProbe("form:"+n+"+payload", true, n)
	}
	if len(out) > cap {
		out = out[:cap]
	}
	return out
}
