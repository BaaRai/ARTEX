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
	sstiProbeCap     = 6
	sstiProbeTimeout = 3 * time.Second
	sstiTotalBudget  = 20 * time.Second
)

// sstiPayloads covers the four template syntaxes seen in the wild (Jinja2,
// EL/JSP-style, ERB, Mustache-variant). A rendered engine collapses any of
// them to 1787569 at the mutated point — a product unlikely to be on the page
// already (a "49" is everywhere: prices, counts, ids).
var sstiPayloads = []string{"{{1337*1337}}", "${1337*1337}", `<%= 1337*1337 %>`, "#{1337*1337}"}

const sstiEvaluatedTo = "1787569"

// ValidateSSTI confirms or refutes a reported server-side template injection
// on one captured request. Pinned semantics (onda 2.4):
//
//   - CleanReplay first; unstable baseline -> inconclusive (probes skipped).
//   - Each of the 4 payloads is appended to every query param (sorted), cut
//     to the 6-probe cap.
//   - confirmed when the product appears in the response where the stable
//     baseline had none (rendered evaluation, attributed by delta).
//   - a baseline that already carries the product defeats attribution ->
//     inconclusive, no probes sent.
//   - stable baseline + every probe rendered nothing -> refuted.
//
// Documented limitation: form-encoded and POST JSON templates are out of
// scope — the retester weighs that risk.
func ValidateSSTI(ctx context.Context, c Client, snap Snapshot) ProbeResult {
	res := ProbeResult{Class: "ssti", Outcome: Inconclusive}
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
	// SSTI attributes by the product's delta against this baseline body, not by
	// hash: a baseline that already shows it can neither confirm nor refute.
	if bytes.Contains(baseline.Body, []byte(sstiEvaluatedTo)) {
		res.Evidence = append(res.Evidence, fmt.Sprintf("baseline already contains %s: evaluation unattributable", sstiEvaluatedTo))
		return res
	}

	u, err := url.Parse(snap.URL)
	if err != nil {
		res.Evidence = append(res.Evidence, "unparseable url")
		return res
	}
	queryKeys := sortedKeys(u.Query())
	if len(queryKeys) == 0 {
		res.Evidence = append(res.Evidence, "no query field")
		return res
	}

	var attempted int
	for _, n := range queryKeys {
		for _, p := range sstiPayloads {
			if attempted >= sstiProbeCap {
				break
			}
			if time.Since(start) >= sstiTotalBudget {
				res.Evidence = append(res.Evidence, "probe budget exhausted")
				return res
			}
			q := cloneValues(u.Query())
			q.Set(n, q.Get(n)+p)
			nu := *u
			nu.RawQuery = q.Encode()
			ns := Snapshot{Method: snap.Method, URL: nu.String(), Headers: snap.Headers, Body: snap.Body}
			label := fmt.Sprintf("%s+%q", n, p)

			pctx, cancel := context.WithTimeout(ctx, sstiProbeTimeout)
			req, err := requestFromSnapshot(pctx, ns)
			var cap *Capture
			if err == nil {
				cap, err = c.Do(pctx, req)
			}
			cancel()
			attempted++
			if err != nil {
				res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s: %v", label, err))
				return res // transport failure -> inconclusive
			}
			if bytes.Contains(cap.Body, []byte(sstiEvaluatedTo)) {
				res.Outcome = Confirmed
				res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s evaluated to %s (absent in baseline)", label, sstiEvaluatedTo))
				return res
			}
		}
	}
	res.Outcome = Refuted
	res.Evidence = append(res.Evidence, fmt.Sprintf("no payload evaluated across %d probes", attempted))
	return res
}
