package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/bbot"
	"github.com/Autumn-27/artex/server/perm"
)

// bbot recon API (Function → Recon in the web UI).
//
//	GET  /api/bbot/health            sidecar health and versions
//	GET  /api/bbot/scans             recent scans
//	POST /api/bbot/scans             start a passive scan {seeds, scan_name, timeout_seconds}
//	GET  /api/bbot/scans/{id}        one scan
//	GET  /api/bbot/scans/{id}/output output.json
//
// The page is operator-facing. Agent authorization is separate: the bbot_recon
// tool checks the task's approved scope before it calls the sidecar.
func (s *Server) registerBbotRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/bbot/health", perm.Authenticated, s.bbotHealth)
	s.handle(mux, "GET /api/bbot/scans", perm.Authenticated, s.bbotScans)
	s.handle(mux, "POST /api/bbot/scans", perm.Authenticated, s.bbotStart)
	s.handle(mux, "GET /api/bbot/scans/{id}", perm.Authenticated, s.bbotScan)
	s.handle(mux, "GET /api/bbot/scans/{id}/output", perm.Authenticated, s.bbotOutput)
}

func (s *Server) bbotHealth(w http.ResponseWriter, r *http.Request) {
	c := bbot.FromEnv()
	if !c.Configured() {
		writeErr(w, 409, "bbot recon is not configured: start the bbot sidecar and set ARTEX_BBOT_URL")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	h, err := c.Health(ctx)
	if err != nil {
		writeErr(w, 502, "bbot sidecar: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"url": c.BaseURL(), "health": h})
}

func (s *Server) bbotScans(w http.ResponseWriter, r *http.Request) {
	c := bbot.FromEnv()
	if !c.Configured() {
		writeErr(w, 409, "bbot recon is not configured: start the bbot sidecar and set ARTEX_BBOT_URL")
		return
	}
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	scans, err := c.Scans(ctx, limit)
	if err != nil {
		writeErr(w, 502, "bbot sidecar: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scans": scans})
}

func (s *Server) bbotStart(w http.ResponseWriter, r *http.Request) {
	c := bbot.FromEnv()
	if !c.Configured() {
		writeErr(w, 409, "bbot recon is not configured: start the bbot sidecar and set ARTEX_BBOT_URL")
		return
	}
	var req bbot.ScanRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, 400, "invalid request body: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	scan, err := c.Start(ctx, req)
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 409") {
			writeErr(w, 409, "a bbot scan is already running; wait for it to finish")
			return
		}
		writeErr(w, 502, "bbot sidecar: "+err.Error())
		return
	}
	writeJSON(w, 202, scan)
}

func (s *Server) bbotScan(w http.ResponseWriter, r *http.Request) {
	c := bbot.FromEnv()
	if !c.Configured() {
		writeErr(w, 409, "bbot recon is not configured: start the bbot sidecar and set ARTEX_BBOT_URL")
		return
	}
	id := r.PathValue("id")
	if bbot.ValidID(id) != nil {
		writeErr(w, 400, "invalid scan id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	scan, err := c.Scan(ctx, id)
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") {
			writeErr(w, 404, "scan not found")
			return
		}
		writeErr(w, 502, "bbot sidecar: "+err.Error())
		return
	}
	writeJSON(w, 200, scan)
}

func (s *Server) bbotOutput(w http.ResponseWriter, r *http.Request) {
	c := bbot.FromEnv()
	if !c.Configured() {
		writeErr(w, 409, "bbot recon is not configured: start the bbot sidecar and set ARTEX_BBOT_URL")
		return
	}
	id := r.PathValue("id")
	if bbot.ValidID(id) != nil {
		writeErr(w, 400, "invalid scan id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	data, err := c.Output(ctx, id)
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 409") {
			writeErr(w, 409, "the scan has not finished successfully or has no output")
			return
		}
		writeErr(w, 502, "bbot sidecar: "+err.Error())
		return
	}
	scan, _ := c.Scan(ctx, id)
	name := "bbot-output.json"
	if scan.ScanName != "" {
		name = scan.ScanName + "-output.json"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(name))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}
