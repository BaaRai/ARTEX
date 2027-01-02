package traffic

import (
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
)

// A front proxy can copy the application's recurring response headers onto a
// decoy, so the page no longer loses the fingerprint the guessed-path rule
// (decoy_guessed.go) looks for. The copy betrays itself on a validator header.
//
// An ETag is a function of the body: a real route, and any cache in front of it,
// returns the same ETag for the same bytes, and a new one only when the bytes
// change. A decoy that stamps a freshly generated ETag onto every answer returns
// two different ETags for one byte-identical page -- a contradiction no caching
// application produces. That is what this rule looks for, and only that: identical
// bodies, different strong validators, seen on the same route.
//
// It stays silent unless the bodies are byte-identical (same trimmed-body hash)
// and both carry an ETag, so a route whose content genuinely changed, or that
// never sends an ETag, is never marked.
const (
	mirroredMinBody = guessedMinSameBody // 64 bytes; two tiny identical bodies say nothing
	mirroredMinTags = 2                  // distinct ETags on one unchanged body
)

const mirroredDecoyReason = "suspected_decoy_trap: a response validator (ETag) changes across byte-identical bodies, a fingerprint stamped on rather than written by the application"

// validatorEtagHash hashes the ETag of a response, or returns 0 when it carries
// none. Only the hash is kept, never the value, as with the rest of decoyRow.
func validatorEtagHash(h http.Header) uint64 {
	v := strings.TrimSpace(h.Get("Etag"))
	if v == "" {
		return 0
	}
	return rowHash(v)
}

// mirroredValidatorDecoys returns, by route path, the routes that returned a
// byte-identical body with more than one ETag. records are one authority's
// exchanges; order does not matter.
func mirroredValidatorDecoys(records []decoyRow) map[string][]string {
	// path -> body hash -> set of distinct ETag hashes seen for that body.
	byRoute := map[string]map[uint64]map[uint64]bool{}
	for _, r := range records {
		if r.status != http.StatusOK || r.blank || r.bodyLen < mirroredMinBody || r.etag == 0 || r.path == "" {
			continue
		}
		bodies := byRoute[r.path]
		if bodies == nil {
			bodies = map[uint64]map[uint64]bool{}
			byRoute[r.path] = bodies
		}
		tags := bodies[r.body]
		if tags == nil {
			tags = map[uint64]bool{}
			bodies[r.body] = tags
		}
		tags[r.etag] = true
	}
	out := map[string][]string{}
	for p, bodies := range byRoute {
		for _, tags := range bodies {
			if len(tags) >= mirroredMinTags {
				out[p] = []string{"etag"}
				break
			}
		}
	}
	return out
}

// mirroredValidatorSignals reports one signal per flagged route, skipping any
// route another rule has already quarantined so a path is not signalled twice.
func mirroredValidatorSignals(records []decoyRow, decoys map[string][]string, quar map[string]string, hostDisplay string) []PassiveSignal {
	names := make([]string, 0, len(decoys))
	for p := range decoys {
		if quar[p] == "" {
			names = append(names, p)
			quar[p] = mirroredDecoyReason
		}
	}
	sort.Strings(names)
	var signals []PassiveSignal
	for _, p := range names {
		shown := redactDeceptionPath(p)
		sig := PassiveSignal{
			Kind: "SUSPECTED_DECOY_TRAP", Severity: "medium", Host: hostDisplay, Method: http.MethodGet,
			Template: shown, Context: "mirrored_fingerprint", Count: 1,
			Detail: fmt.Sprintf("provenance=mirrored_fingerprint route=%s inconsistent_validator=etag", shown),
		}
		if i := slices.IndexFunc(records, func(r decoyRow) bool { return r.status == http.StatusOK && r.path == p }); i >= 0 {
			sig.SampleID, sig.Method = records[i].id, canonicalMethod(records[i].method)
		}
		signals = append(signals, sig)
	}
	return signals
}
