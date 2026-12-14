// Traffic capture/replay HTTP handlers
// Extracted verbatim from server.go during the onda 6 H5 god-file split.
// Byte-exact move; see ARCHITECTURE.md section 2 for the register.

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "exchanges": []any{}, "rewrite": traffic.RewriteStats{}})
		return
	}
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 0)
	size := atoiDefault(q.Get("size"), 100)
	// company narrows the list to the hosts that company owns, so the page
	// follows the sidebar switcher like every other asset-backed view.
	hosts, err := s.companyHosts(int64(atoiDefault(q.Get("company"), 0)))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pq, err := parseTrafficPageQuery(q)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pq.Hosts = hosts
	pq.MatchNone = q.Get("company") != "" && len(hosts) == 0 // a company owning no host matches nothing
	ex, matched, _ := tr.Page(pq, page, size)
	count, _ := tr.Count() // global total, for the stat card
	// O proxy que os agents usam: o proxy local de gravação quando o capture está
	// ligado, senão o proxy global de egress — que pode carregar user:pass e vai
	// mascarado como no GET /api/settings (era s.m.ProxyAddr() cru).
	enabled := s.m.TrafficEnabled()
	proxy := maskedSecret(s.m.GlobalProxy())
	if enabled {
		proxy = tr.ProxyAddr()
	}
	writeJSON(w, 200, map[string]any{
		"enabled":   enabled, // reflect the capture toggle
		"proxy":     proxy,
		"count":     count,   // total recorded (unfiltered)
		"total":     matched, // rows matching the current filter (for pagination)
		"page":      page,
		"size":      size,
		"exchanges": trafficDTOs(ex),
		"rewrite":   tr.RewriteStats(),
	})
}

// getTrafficHosts returns distinct recorded hosts with counts, for the page's
// target picker (pick a host → filter the list, then delete it).
func (s *Server) getTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"hosts": []any{}})
		return
	}
	hosts, err := tr.Hosts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": hosts})
}

// deleteTraffic removes recorded traffic for every host containing the query's
// host substring (the page's host filter is substring-based, so what you
// filtered is what gets deleted): index rows + each host's file tree, then
// garbage-collects blobs no remaining exchange references. Empty host → 400.
// Returns the number of exchanges deleted.
func (s *Server) deleteTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeErr(w, 400, "missing host")
		return
	}
	n, err := tr.DeleteHost(host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteTrafficHosts removes traffic for a set of EXACT hosts (JSON body
// {"hosts": [...]}) — the batch path for the page's multi-select delete. Exact
// match, so picking "api.example.com" never sweeps "api.example.com.cn".
// Returns the number of exchanges deleted.
func (s *Server) deleteTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	hosts := make([]string, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		writeErr(w, 400, "missing hosts")
		return
	}
	n, err := tr.DeleteHostsExact(hosts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteAllTraffic purges every recorded exchange, then compacts the index so
// the space is actually returned to the filesystem — an emptied index is the one
// moment a full rewrite is cheap. Evidence already bound to a finding lives in
// the evidence store and is deliberately left alone. Returns the number of
// exchanges deleted and the bytes of index reclaimed.
func (s *Server) deleteAllTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	n, reclaimed, err := tr.DeleteAll()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "reclaimed": reclaimed})
}

// getTrafficExchange returns the full raw request/response of one exchange,
// read on demand from the traffic tree (bodies are not in the paged list).
func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	// A WebSocket or SSE exchange carries its messages separately
	// (GET /api/traffic/stream); stream_kind is "" for an ordinary exchange.
	count, kind, err := tr.StreamInfo(id)
	if err != nil {
		log.Printf("[traffic] stream info for %s: %v", id, err)
	}
	// The bodies alone do not say which exchange they belong to or when it was
	// captured; the benchmark's R2 check needs both to credit a finding that
	// references this exchange.
	out := map[string]any{"req": req, "resp": resp, "stream_count": count, "stream_kind": kind}
	if meta, merr := tr.Meta(id); merr == nil {
		out["id"], out["ts"] = meta.ID, meta.TS
	} else {
		log.Printf("[traffic] metadata for %s: %v", id, merr)
	}
	writeJSON(w, 200, out)
}

// getTrafficStream returns one page of a WebSocket/SSE exchange's messages in
// order (limit 1..200, default 50). direction=c2s or s2c keeps one side of the
// conversation (plus the meta limit marker); any other non-empty value is a 400.
// total counts rows for pagination; message_total excludes meta limit markers.
func (s *Server) getTrafficStream(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("exchange"))
	if id == "" {
		writeErr(w, 400, "missing exchange")
		return
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	direction := strings.ToLower(strings.TrimSpace(q.Get("direction")))
	page, err := tr.StreamMessagePageByDirection(id, direction, offset, limit)
	if errors.Is(err, traffic.ErrBadStreamDirection) {
		writeErr(w, 400, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, page)
}

// maxReplayRequestBytes bounds the replay request body (JSON, with the payload
// possibly base64-encoded); traffic.Replay applies its own body limit after
// decoding.
const maxReplayRequestBytes = 16 << 20

// replayTraffic sends an edited request through the recording proxy and returns
// the response; the proxy records the exchange like any other.
//
// Operator-only: this is the equivalent of pointing a browser at the proxy, and
// no agent tool exposes it. If an agent tool is ever added, it must go through
// the target gate and the task's scope like every other outbound request.
func (s *Server) replayTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic disabled")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxReplayRequestBytes)
	var body struct {
		Method     string                 `json:"method"`
		URL        string                 `json:"url"`
		Headers    []traffic.ReplayHeader `json:"headers"`
		Body       string                 `json:"body"`
		BodyBase64 bool                   `json:"body_base64"`
		ApplyRules bool                   `json:"apply_rules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, 413, "replay request too large")
			return
		}
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	payload := []byte(body.Body)
	if body.BodyBase64 {
		decoded, err := base64.StdEncoding.DecodeString(body.Body)
		if err != nil {
			writeErr(w, 400, "body is not valid base64: "+err.Error())
			return
		}
		payload = decoded
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := tr.Replay(ctx, traffic.ReplayRequest{
		Method:     body.Method,
		URL:        body.URL,
		Headers:    body.Headers,
		Body:       payload,
		ApplyRules: body.ApplyRules,
	})
	switch {
	case errors.Is(err, traffic.ErrReplayTooLarge):
		writeErr(w, 413, err.Error())
		return
	case errors.Is(err, traffic.ErrReplayInvalid):
		writeErr(w, 400, err.Error())
		return
	case errors.Is(err, context.DeadlineExceeded):
		writeErr(w, 504, "replay timed out")
		return
	case err != nil:
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"status": res.Status, "headers": res.Headers, "raw": res.Raw, "duration_ms": res.DurationMS,
		"truncated": res.Truncated, "recorded": res.Recorded,
	})
}

// streamReplayTraffic is the operator face of the agent's traffic_stream_replay
// tool: same engine, same error mapping, JSON result straight through.
func (s *Server) streamReplayTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic disabled")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxReplayRequestBytes)
	var req traffic.StreamReplayRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, 413, "stream replay request too large")
			return
		}
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := tr.StreamReplay(ctx, req)
	switch {
	case errors.Is(err, traffic.ErrReplayInvalid), errors.Is(err, traffic.ErrNoStreamFrames), errors.Is(err, traffic.ErrBadStreamDirection):
		writeErr(w, 400, err.Error())
		return
	case errors.Is(err, context.DeadlineExceeded):
		writeErr(w, 504, "stream replay timed out")
		return
	case err != nil:
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// getTrafficBlob streams one oversized body by its sha256. Bodies past the inline
// threshold are not carried by the exchange endpoint — it returns a preview plus
// an "@blob sha256:<hash>" pointer — so this is how the UI fetches them whole.
// Streamed rather than buffered: these are the bodies too large to hold in memory.
func (s *Server) getTrafficBlob(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	hash := strings.TrimSpace(r.URL.Query().Get("hash"))
	if hash == "" {
		writeErr(w, 400, "missing hash")
		return
	}
	f, size, err := tr.Blob(hash)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("[traffic] blob %s download interrupted: %v", hash, err)
	}
}
