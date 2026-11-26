package llmreplay

import (
	"crypto/sha256"
	"errors"
)

// The cache numbers of a replay row are simulated: replay cannot measure a
// provider's cache. The simulation counts bytes a provider could have reused,
// nothing more, and a row says so by carrying them in cache.simulated_prefix_reuse
// and never in provider_usage.

// SimRequest is one request as the simulation sees it. Markers are the
// cache_control markers the server noted (offsets into Body).
type SimRequest struct {
	Session string
	Dialect string
	Body    []byte
	Markers []CacheMarker
}

// PrefixReuse is the simulated result for one request.
type PrefixReuse struct {
	// MarkedPrefixBytes is the largest marked prefix of the request (Anthropic).
	MarkedPrefixBytes int
	// ReusedBytes is the part of the request a cache could have reused.
	ReusedBytes int
}

// SimulatePrefixReuse simulates prefix reuse over requests in the given order;
// the caller gives a deterministic order (per session, in the order the session
// sent them). Anthropic: a marked prefix (the body up to the end of a block that
// carries a marker) that is byte-identical to a marked prefix of an earlier
// request of the run is reused; the result is the longest such prefix. OpenAI:
// the common byte prefix of a request and the previous request of its session.
func SimulatePrefixReuse(reqs []SimRequest) ([]PrefixReuse, error) {
	seen := map[[32]byte]bool{}
	last := map[string][]byte{}
	out := make([]PrefixReuse, 0, len(reqs))
	for _, r := range reqs {
		var res PrefixReuse
		switch r.Dialect {
		case dialectAnthropicMessages:
			var hashes [][32]byte
			for _, m := range r.Markers {
				if m.End < 0 || m.End > len(r.Body) {
					return nil, errors.New("llmreplay: a cache marker lies outside the request body")
				}
				h := sha256.Sum256(r.Body[:m.End])
				hashes = append(hashes, h)
				res.MarkedPrefixBytes = max(res.MarkedPrefixBytes, m.End)
				if seen[h] {
					res.ReusedBytes = max(res.ReusedBytes, m.End)
				}
			}
			for _, h := range hashes {
				seen[h] = true
			}
		case dialectOpenAIChat:
			prev := last[r.Session]
			n := min(len(prev), len(r.Body))
			i := 0
			for i < n && prev[i] == r.Body[i] {
				i++
			}
			res.ReusedBytes = i
			last[r.Session] = r.Body
		default:
			return nil, errors.New("llmreplay: unknown dialect")
		}
		out = append(out, res)
	}
	return out, nil
}

// SimulatedCache sums a simulation into the cache cells of a replay row. The
// reporting field stays unset: a replay row says nothing about whether a
// provider reports cache numbers.
func SimulatedCache(reqs []SimRequest) (RowCache, error) {
	res, err := SimulatePrefixReuse(reqs)
	if err != nil {
		return RowCache{}, err
	}
	var markers, marked, reused int64
	for i, r := range res {
		markers += int64(len(reqs[i].Markers))
		marked += int64(r.MarkedPrefixBytes)
		reused += int64(r.ReusedBytes)
	}
	m, p, u := Counted(markers), Bytes(marked), Bytes(reused)
	return RowCache{Markers: &m, MarkedPrefixBytes: &p, SimulatedPrefixReuse: &u}, nil
}
