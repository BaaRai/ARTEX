package validators

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// sqliErrSig matches engine-specific SQL error fingerprints surfaced in an
// HTTP response. Any hit is direct proof that injected text reached SQL parsing.
var sqliErrSig = regexp.MustCompile(`(?i)(SQLSTATE\[|ORA-\d{5}|Unclosed quotation mark|syntax error at or near|You have an error in your SQL)`)

// Pinned probe budget: hard cap of 6 probes, 3s each, 20s total including the
// clean replay and the baseline.
const (
	sqliProbeCap     = 6
	sqliProbeTimeout = 3 * time.Second
	// sqliTimingFloor: a DB-sleep probe must add at least this much latency over
	// the stable baseline to confirm (the sleep actually executed). Filters noise
	// on a slow target. Blind-timing closes the documented "blind SQLi survives as
	// refuted" gap: the reaction probes see no error-signature / status / body
	// delta on a blind inject — only the latency jump gives it away.
	sqliTimingFloor = 1 * time.Second
	// sqliTimingTimeout: headroom for a real DB sleep (SLEEP(3)/pg_sleep(3)/
	// WAITFOR '0:0:3') to finish and be measured — longer than sqliProbeTimeout.
	sqliTimingTimeout = 6 * time.Second
)

// sqliTotalBudget is a var only so tests can shrink it.
var sqliTotalBudget = 20 * time.Second

type sqliProbe struct {
	label string // one-line identification of the injected variant
	snap  Snapshot
	ctl   Snapshot // sqli reaction probes only: the same field + sqliControlChar
}

// sqliControlChar is the harmless control appended to the probed field: a
// status/body change that this plain letter also causes (reflection, strict
// input validation) is not attributable to SQL.
const sqliControlChar = "a"

// ValidateSQLi confirms or refutes a reported SQL injection on one captured
// request. Pinned semantics (onda 2.4):
//
//   - CleanReplay first; an unstable baseline makes reactions unattributable
//     -> inconclusive (probes skipped).
//   - Up to 6 probes at 3s each, 20s total: ' and " appended to every query
//     param and to the first two form-urlencoded fields, plus one boolean
//     variant x' OR '1'='1 on the first field.
//   - confirmed on any: SQL error signature, status change, or body delta vs
//     the stable baseline (the stability gate already excludes volatile
//     variation). A status/body change is attributed only when a harmless
//     control (the same field + sqliControlChar, one extra request per field)
//     leaves the baseline untouched — otherwise it is reflection or input
//     validation, not SQL. One attributed reaction stops the run early.
//   - stable baseline + zero reaction across all probes -> refuted.
//   - timeout / network error -> inconclusive.
//
// Documented limitation: blind (out-of-band, no response delta) SQLi can
// survive as refuted — the independent retester weighs that risk.
func ValidateSQLi(ctx context.Context, c Client, snap Snapshot) ProbeResult {
	res := ProbeResult{Class: "sqli", Outcome: Inconclusive}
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
	baseHash := sha256.Sum256(baseline.Body)

	probes := buildSqliProbes(snap)
	if len(probes) == 0 {
		res.Evidence = append(res.Evidence, "no injectable query/form field")
		return res
	}

	controls := map[string]*Capture{} // control replies, one per probed field
	for _, p := range probes {
		if time.Since(start) >= sqliTotalBudget {
			res.Evidence = append(res.Evidence, "probe budget exhausted")
			return res
		}
		pctx, cancel := context.WithTimeout(ctx, sqliProbeTimeout)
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
		if reason, ok := sqliReaction(baseline, baseHash, cap); ok {
			if !sqliErrSig.Match(cap.Body) {
				// A status/body change counts only when the harmless control on
				// the same field leaves the response untouched.
				key := p.ctl.URL + "\x00" + string(p.ctl.Body)
				ctl, seen := controls[key]
				if !seen {
					cctx, ccancel := context.WithTimeout(ctx, sqliProbeTimeout)
					ctl, err = sendSnapshot(cctx, c, p.ctl)
					ccancel()
					if err != nil {
						res.Evidence = append(res.Evidence, fmt.Sprintf("control for %s: %v", p.label, err))
						return res // transport failure -> inconclusive
					}
					controls[key] = ctl
				}
				if _, ctlReacts := sqliReaction(baseline, baseHash, ctl); ctlReacts {
					res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s: %s also caused by a harmless %q (not attributed)", p.label, reason, sqliControlChar))
					continue
				}
			}
			res.Outcome = Confirmed
			res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s reacted: %s", p.label, reason))
			return res // one attributed reaction is enough; stop early
		}
	}

	// Blind-timing phase: the reaction probes above only see error-signature /
	// status / body-delta. A BLIND injection changes none of those — it just makes
	// the DB sleep. Inject DB-sleep payloads (MySQL SLEEP, Postgres pg_sleep,
	// MSSQL WAITFOR) into the first injectable field and confirm when the response
	// latency jumps by >= sqliTimingFloor over the stable baseline.
	timingProbes := buildSqliTimingProbes(snap)
	timingFailed := false
	for _, p := range timingProbes {
		if time.Since(start) >= sqliTotalBudget {
			res.Evidence = append(res.Evidence, "timing budget exhausted: blind injection not measured")
			return res // inconclusive, not refuted
		}
		pctx, cancel := context.WithTimeout(ctx, sqliTimingTimeout)
		req, err := requestFromSnapshot(pctx, p.snap)
		var cap *Capture
		if err == nil {
			cap, err = c.Do(pctx, req)
		}
		cancel()
		if err != nil {
			// The quote probes answered in time, so a sleep probe that outlives
			// the timeout (a per-row sleep) already proves timeout-baseline of
			// delay: the same floor rule as a measured delta.
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil && sqliTimingTimeout-baseline.Latency >= sqliTimingFloor {
				res.Outcome = Confirmed
				res.Evidence = append(res.Evidence, fmt.Sprintf("blind timing: probe %s hung past the %s timeout (baseline %dms)", p.label, sqliTimingTimeout, baseline.Latency.Milliseconds()))
				return res
			}
			res.Evidence = append(res.Evidence, fmt.Sprintf("timing probe %s: %v", p.label, err))
			timingFailed = true
			continue // one timing probe failing does not abort the phase
		}
		if delta := cap.Latency - baseline.Latency; delta >= sqliTimingFloor {
			res.Outcome = Confirmed
			res.Evidence = append(res.Evidence, fmt.Sprintf("blind timing: probe %s latency +%dms vs baseline %dms", p.label, delta.Milliseconds(), baseline.Latency.Milliseconds()))
			return res
		}
	}

	if timingFailed {
		res.Evidence = append(res.Evidence, "a timing probe failed: blind injection not ruled out")
		return res // inconclusive
	}
	res.Outcome = Refuted
	res.Evidence = append(res.Evidence, fmt.Sprintf("no reaction across %d probes + %d timing probes", len(probes), len(timingProbes)))
	return res
}

// sqliReaction classifies one probe response against the stable baseline,
// strongest signal first: engine error signature, status change, body delta.
func sqliReaction(base *Capture, baseHash [32]byte, got *Capture) (string, bool) {
	if m := sqliErrSig.Find(got.Body); m != nil {
		sig := strings.TrimSpace(string(m))
		if len(sig) > 48 {
			sig = sig[:48]
		}
		return "sql-error-signature " + sig, true
	}
	if got.Status != base.Status {
		return fmt.Sprintf("status %d->%d", base.Status, got.Status), true
	}
	if h := sha256.Sum256(got.Body); !bytes.Equal(h[:], baseHash[:]) {
		return fmt.Sprintf("body delta size %d->%d", len(base.Body), len(got.Body)), true
	}
	return "", false
}

// buildSqliProbes derives the deterministic probe sequence: quote payloads on
// every query param (sorted for reproducibility), then on the first two
// form-urlencoded fields, then one boolean variant on the first available
// field — cut to the hard cap of 6.
func buildSqliProbes(snap Snapshot) []sqliProbe {
	u, err := url.Parse(snap.URL)
	if err != nil {
		return nil
	}
	query := cloneValues(u.Query())
	formNames, form, hasForm := formFields(snap, 2)

	var out []sqliProbe
	mutate := func(onForm bool, name, payload string) Snapshot {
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
		return ns
	}
	addProbe := func(label string, onForm bool, name, payload string) {
		out = append(out, sqliProbe{label: label, snap: mutate(onForm, name, payload), ctl: mutate(onForm, name, sqliControlChar)})
	}

	for _, n := range sortedKeys(query) {
		for _, p := range []string{"'", `"`} {
			addProbe(fmt.Sprintf("%s+%q", n, p), false, n, p)
		}
	}
	for _, n := range formNames {
		for _, p := range []string{"'", `"`} {
			addProbe(fmt.Sprintf("form:%s+%q", n, p), true, n, p)
		}
	}
	if first := firstField(sortedKeys(query), formNames); first != "" {
		onForm := false
		if _, ok := query[first]; !ok {
			onForm = true
		}
		addProbe(fmt.Sprintf("%s+\"x' OR '1'='1\"", first), onForm, first, `x' OR '1'='1`)
	}
	if len(out) > sqliProbeCap {
		out = out[:sqliProbeCap]
	}
	return out
}

// sqliTimingPayloads are DB-dialect sleep probes for the blind-timing phase.
// Each makes the request carry a marker (SLEEP / WAITFOR) that a blind
// injection would actually execute; the validator measures the latency jump,
// not the response shape.
var sqliTimingPayloads = []struct {
	label   string
	payload string
}{
	{"mysql-sleep", `x' AND SLEEP(3)-- `},
	{"pg-sleep", `x'||pg_sleep(3)-- `}, // not AND: pg_sleep returns void, AND needs boolean
	{"mssql-waitfor", `x'; WAITFOR DELAY '0:0:3'-- `},
}

// buildSqliTimingProbes injects the DB-sleep payloads into the first injectable
// field (query param first, else first form field) — the same field selection
// the reaction probes use — and returns one probe per dialect. Nil when the
// snapshot carries no injectable field.
func buildSqliTimingProbes(snap Snapshot) []sqliProbe {
	u, err := url.Parse(snap.URL)
	if err != nil {
		return nil
	}
	query := cloneValues(u.Query())
	formNames, form, hasForm := formFields(snap, 1)

	var field string
	onForm := false
	if ks := sortedKeys(query); len(ks) > 0 {
		field = ks[0]
	} else if hasForm && len(formNames) > 0 {
		field = formNames[0]
		onForm = true
	} else {
		return nil
	}

	var out []sqliProbe
	for _, tp := range sqliTimingPayloads {
		q := cloneValues(query)
		nu := *u
		ns := Snapshot{Method: snap.Method, Headers: snap.Headers}
		if onForm {
			f := cloneValues(form)
			f.Set(field, f.Get(field)+tp.payload)
			nu.RawQuery = q.Encode()
			ns.Body = []byte(f.Encode())
		} else {
			q.Set(field, q.Get(field)+tp.payload)
			nu.RawQuery = q.Encode()
			ns.Body = snap.Body
		}
		ns.URL = nu.String()
		out = append(out, sqliProbe{label: tp.label, snap: ns})
	}
	return out
}

// formFields reports whether the snapshot carries a form-urlencoded body and,
// if so, its first n field names (sorted) plus the parsed values.
func formFields(snap Snapshot, n int) ([]string, url.Values, bool) {
	if len(snap.Body) == 0 {
		return nil, nil, false
	}
	ct := snapshotHeaderValue(snap.Headers, "Content-Type")
	if !strings.Contains(strings.ToLower(ct), "application/x-www-form-urlencoded") {
		return nil, nil, false
	}
	v, err := url.ParseQuery(string(snap.Body))
	if err != nil {
		return nil, nil, false
	}
	keys := sortedKeys(v)
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys, v, true
}

func sortedKeys(v url.Values) []string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func firstField(queryKeys, formKeys []string) string {
	if len(queryKeys) > 0 {
		return queryKeys[0]
	}
	if len(formKeys) > 0 {
		return formKeys[0]
	}
	return ""
}

func cloneValues(v url.Values) url.Values {
	c := make(url.Values, len(v))
	for k, vs := range v {
		c[k] = append([]string(nil), vs...)
	}
	return c
}
