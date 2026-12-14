package validators

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Onda 7 T2 — the money class: deterministic tracking of the number the
// operator cares about. Pinned budget shape mirrors the ssrf class (onda 2.4).
const (
	moneyProbeCap     = 4
	moneyProbeTimeout = 3 * time.Second
	moneyTotalBudget  = 20 * time.Second
)

// moneyParamRe selects amount-like parameters using the SAME vocabulary as
// db.moneyAmountParams (the ask-gate's ALT2 family) - one source of truth for
// what "money" means across egress pacing, the ask-rule and this probe. Onda 13
// widened both together so broker/miner targets (slippage, payout, spread,
// shares, units, lots, cost, balance) probe the parameters that actually move
// their money instead of falling through to "no amount-like parameter".
var moneyParamRe = regexp.MustCompile(`(?i)^(amount|values?|prices?|quantit(?:y|ies)|qtys?|totals?|sums?|fees?|rates?|deposits?|withdrawals?|topups?|credits?|debits?|slippage|spreads?|payouts?|shares?|units?|lots?|costs?|balances?)$`)

// ValidateMoney confirms or refutes a reported money-class finding on one
// captured request. Pinned semantics (onda 7, builder-check decision #1 lets
// mutating bindings through the confirmed-gate for this class only):
//
//   - No numeric amount-like parameter -> inconclusive with ZERO requests.
//   - CleanReplay next; unstable baseline -> inconclusive (probes skipped).
//   - Every amount-like query param (sorted) and the first two form fields
//     with a NUMERIC value are perturbed (doubled), cut to the moneyProbeCap.
//   - confirmed when a probe response contains the perturbed value as a
//     number that the stable baseline body does not: the application tracks
//     the mutated number (echo or derived total).
//   - inert bodies across all probes -> refuted; no numeric amount-like
//     parameter -> inconclusive (nothing to probe).
//
// Documented heuristic: a target whose response never repeats the input (e.g.
// pure side-effect endpoints) stays refuted-or-inconclusive and the LLM
// risk-gate still weighs it — fail-open, same contract as every class. A hung
// probe is INCONCLUSIVE here (unlike ssrf, where the hang IS the signal):
// money has no latency story to attribute.
func ValidateMoney(ctx context.Context, c Client, snap Snapshot) ProbeResult {
	res := ProbeResult{Class: "money", Outcome: Inconclusive}
	start := time.Now()

	// Probes first: the binding may mutate state, so with nothing to perturb it
	// is not replayed at all.
	probes := buildMoneyProbes(snap)
	if len(probes) == 0 {
		res.Evidence = append(res.Evidence, "no amount-like parameter")
		return res
	}

	base, stable, ev := cleanReplay(ctx, c, snap)
	res.Stable = stable
	res.Evidence = append(res.Evidence, ev...)
	if !stable {
		res.Evidence = append(res.Evidence, "probes skipped: unstable baseline")
		return res
	}

	for _, p := range probes {
		if time.Since(start) >= moneyTotalBudget {
			res.Evidence = append(res.Evidence, "probe budget exhausted")
			return res
		}
		pctx, cancel := context.WithTimeout(ctx, moneyProbeTimeout)
		req, err := requestFromSnapshot(pctx, p.snap)
		var cap *Capture
		if err == nil {
			cap, err = c.Do(pctx, req)
		}
		cancel()
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s: hung past the %s timeout", p.label, moneyProbeTimeout))
			} else {
				res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s: %v", p.label, err))
			}
			return res // inconclusive: transport/hang carries no money signal
		}
		// A number the stable baseline already shows ("limit":20) is not the
		// application tracking our perturbation.
		if tracksMoneyNumber(string(cap.Body), p.wantF) && !tracksMoneyNumber(string(base.Body), p.wantF) {
			res.Outcome = Confirmed
			res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s: response tracks the perturbed value (%d bytes body)", p.label, len(cap.Body)))
			return res
		}
	}
	res.Outcome = Refuted
	res.Evidence = append(res.Evidence, fmt.Sprintf("no probe response tracked any perturbed value across %d probes", len(probes)))
	return res
}

// moneyProbe carries one perturbation: the mutated snapshot plus the exact
// string the response must contain for the probe to count as a reaction.
type moneyProbe struct {
	label string
	snap  Snapshot
	want  string
	wantF float64 // numeric form of want — matching is by VALUE, not substring
}

// moneyNumberRe pulls every signed number out of a response body.
var moneyNumberRe = regexp.MustCompile(`-?\d+(?:\.\d+)?`)

// tracksMoneyNumber reports whether the body carries the perturbed value as a
// NUMBER: extracting numeric candidates beats substring matching, so inert
// digits ("120", "20.5", dates) cannot fake a reaction while float-rendered
// echoes ("20.00") still count (onda 7 reviewer R2).
func tracksMoneyNumber(body string, want float64) bool {
	tol := 1e-9 * math.Max(1, math.Abs(want))
	for _, m := range moneyNumberRe.FindAllString(body, -1) {
		v, err := strconv.ParseFloat(m, 64)
		if err != nil {
			continue
		}
		if math.Abs(v-want) <= tol {
			return true
		}
	}
	return false
}

// buildMoneyProbes doubles every numeric amount-like param
// (query sorted, then the first two form fields), cut to the hard cap.
func buildMoneyProbes(snap Snapshot) []moneyProbe {
	u, err := url.Parse(snap.URL)
	if err != nil {
		return nil
	}
	query := cloneValues(u.Query())
	formNames, form, hasForm := formFields(snap, 2)

	var out []moneyProbe
	full := func(lenOut int) bool { return lenOut >= moneyProbeCap }
	addParam := func(label string, onForm bool, name string, cur url.Values, query_, form_ url.Values, u0 *url.URL, hasForm bool) {
		raw := cur.Get(name)
		if raw == "" {
			return
		}
		f, cerr := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if cerr != nil {
			return // numeric perturbation only; prose values carry no arithmetic
		}
		// Doubled only: a zeroed amount "matches" any standalone 0 (an error
		// count, the balance on a rejection page) and proves nothing.
		type pert struct {
			s string
			f float64
		}
		perts := []pert{{strconv.FormatFloat(f*2, 'f', -1, 64), f * 2}}
		for _, pr := range perts {
			q := cloneValues(query_)
			var fv url.Values
			if hasForm {
				fv = cloneValues(form_)
			}
			if onForm {
				fv.Set(name, pr.s)
			} else {
				q.Set(name, pr.s)
			}
			nu := *u0
			nu.RawQuery = q.Encode()
			ns := Snapshot{Method: snap.Method, URL: nu.String(), Headers: snap.Headers}
			if fv != nil {
				ns.Body = []byte(fv.Encode())
			} else {
				ns.Body = snap.Body
			}
			out = append(out, moneyProbe{label: label + "=" + pr.s, snap: ns, want: pr.s, wantF: pr.f})
			if full(len(out)) {
				return
			}
		}
	}

	for _, n := range sortedKeys(query) {
		if moneyParamRe.MatchString(n) {
			addParam(n, false, n, query, query, form, u, hasForm)
			if full(len(out)) {
				break
			}
		}
	}
	for _, n := range formNames {
		if moneyParamRe.MatchString(n) {
			addParam("form:"+n, true, n, form, query, form, u, hasForm)
			if full(len(out)) {
				break
			}
		}
	}
	if len(out) > moneyProbeCap {
		out = out[:moneyProbeCap]
	}
	return out
}
