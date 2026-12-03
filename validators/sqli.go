package validators

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	sqliTotalBudget  = 20 * time.Second
)

type sqliProbe struct {
	label string // one-line identification of the injected variant
	snap  Snapshot
}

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
//     variation). One attributed reaction stops the run early.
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
			res.Outcome = Confirmed
			res.Evidence = append(res.Evidence, fmt.Sprintf("probe %s reacted: %s", p.label, reason))
			return res // one attributed reaction is enough; stop early
		}
	}
	res.Outcome = Refuted
	res.Evidence = append(res.Evidence, fmt.Sprintf("no reaction across %d probes", len(probes)))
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
	addProbe := func(label string, onForm bool, name, payload string) {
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
