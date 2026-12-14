package validators

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/canary"
)

// CanarySpec describes a planted secret for the XBOW "canary-based" validator
// (R2 of the XBOW-style plan). The discovery agent never sees the token; the
// deterministic validator replays the captured request and checks whether the
// token leaks into the response — turning "can a weaker context reach a stronger
// object?" (IDOR / business-logic) into a BINARY verdict.
//
// Sourcing the token (where canaries are planted, and how a finding declares one)
// is the wiring step that follows this mechanism — see the plan doc.
type CanarySpec struct {
	// Token is the secret planted in a location the test context should NOT reach
	// (a GUID / random string). Empty = no canary declared => inconclusive.
	Token string
}

// ValidateCanary replays snap over a CleanReplay-stable baseline and reports
// whether the canary token leaked into the response body.
//
// Pinned semantics (mirror the class validators in this package):
//
//   - no Token          => Inconclusive (nothing to check; ZERO requests sent);
//   - unusable Token    => Inconclusive, ZERO requests (proxy prefix / too short);
//   - unstable baseline => Inconclusive (a leak would be unattributable);
//   - transport failure => Inconclusive;
//   - token present     => Confirmed ("canary recovered" — the boundary leaked,
//     e.g. a lower-privilege request read another account's object);
//   - stable + absent   => Refuted ("canary not reachable" — the boundary held).
func ValidateCanary(ctx context.Context, c Client, snap Snapshot, spec CanarySpec) ProbeResult {
	res := ProbeResult{Class: "canary", Outcome: Inconclusive}
	token := strings.TrimSpace(spec.Token)
	if token == "" {
		res.Evidence = append(res.Evidence, "no canary token declared")
		return res
	}
	// The replay goes through the capture proxy, whose task hooks plant
	// "<!-- axc-<16 hex> -->" into every HTML page: a token carrying that
	// prefix, or shorter than a generated one, is "recovered" from any page.
	if strings.Contains(token, canary.Prefix) || len(token) < len(canary.Prefix)+16 {
		res.Evidence = append(res.Evidence, "canary token rejected: proxy-planted prefix or shorter than a real token")
		return res
	}

	stable, ev := CleanReplay(ctx, c, snap)
	res.Stable = stable
	res.Evidence = append(res.Evidence, ev...)
	if !stable {
		res.Evidence = append(res.Evidence, "canary probe skipped: unstable baseline")
		return res
	}

	got, err := sendSnapshot(ctx, c, snap)
	if err != nil {
		res.Evidence = append(res.Evidence, "canary request error: "+err.Error())
		return res
	}

	if bytes.Contains(got.Body, []byte(token)) {
		res.Outcome = Confirmed
		res.Evidence = append(res.Evidence, fmt.Sprintf("canary recovered: %d-byte response contains the planted token", len(got.Body)))
		return res
	}
	res.Outcome = Refuted
	res.Evidence = append(res.Evidence, "canary not reachable from this context (boundary held)")
	return res
}
