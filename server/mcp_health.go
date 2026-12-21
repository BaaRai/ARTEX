package server

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	// mcpHealthProbeInterval is how often stale servers are considered.
	mcpHealthProbeInterval = 5 * time.Minute
	// mcpHealthTTL is the age after which an enabled server's health is
	// refreshed by a probe. A connect attempt from any run also refreshes it.
	mcpHealthTTL = 10 * time.Minute
)

// mcpHealthProbe keeps the MCP health columns a real, recent signal: every
// enabled server whose last attempt is older than the TTL is probed, so the UI
// badge and mcp_status cannot show a months-old snapshot as live state.
func (s *Server) mcpHealthProbe(ctx context.Context) {
	ticker := time.NewTicker(mcpHealthProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.probeStaleMCPHealth(ctx)
		}
	}
}

// mcpHealthStale reports whether a server's health is old enough to probe.
func mcpHealthStale(m *db.MCPServer, now time.Time) bool {
	return m != nil && (m.LastConnectAt == nil || now.Sub(*m.LastConnectAt) >= mcpHealthTTL)
}

// probeStaleMCPHealth probes each enabled server with stale health. Stdio
// servers are skipped when the sandbox is required: the panel must not start
// agent-controlled local processes there (the task runner owns them).
func (s *Server) probeStaleMCPHealth(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		return
	}
	now := time.Now()
	for _, m := range servers {
		if m == nil || !m.Enabled || m.Transport == "" {
			continue
		}
		if sandboxBlocksStdioMCP(m) {
			continue
		}
		if !mcpHealthStale(m, now) {
			continue
		}
		// Reload right before connecting: an earlier probe may have taken long
		// enough for an operator to disable, delete, or change this server.
		snapAllGen := s.activeMCP.SnapshotAllGen()
		stored, lerr := s.loadMCPServer(ctx, m.ID)
		if lerr != nil || stored == nil || !stored.Enabled || stored.Transport == "" {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		if sandboxBlocksStdioMCP(stored) || !mcpHealthStale(stored, time.Now()) {
			continue
		}
		s.probeOneMCP(ctx, stored, snapAllGen)
	}
}

// probeOneMCP connects, lists tools, closes, and records outcome + latency. The
// outcome is fenced on the configuration revision that was probed: an edit made
// while the probe ran drops the stale result instead of mislabeling the new
// configuration.
func (s *Server) probeOneMCP(ctx context.Context, m *db.MCPServer, snapAllGen map[int64]uint64) {
	pctx, cancel := context.WithTimeout(ctx, mcpConnectTimeout)
	defer cancel()
	setupCtx, doneSetup, setupOK := s.activeMCP.WatchSetup(pctx, m.ID, m.UpdatedAt, snapAllGen)
	if !setupOK {
		return
	}
	start := time.Now()
	record := func(ok bool, errMsg string) {
		if _, err := s.m.pg.UpdateMCPHealthTimedAt(m.ID, m.UpdatedAt, ok, errMsg, time.Since(start)); err != nil {
			log.Printf("[mcp] health probe %s: could not record the outcome: %v", m.Name, err)
		}
	}
	cl, err := connectMCP(setupCtx, m, s.execPriv)
	doneSetup()
	if err != nil {
		if ctx.Err() != nil || s.activeMCP.IsStale(m.ID, m.UpdatedAt, snapAllGen) {
			return
		}
		record(false, "probe: "+err.Error())
		return
	}
	unregister, registered := s.activeMCP.Register(m.ID, m.UpdatedAt, snapAllGen, cl)
	if !registered {
		return
	}
	defer unregister()
	_, terr := cl.Tools(pctx)
	_ = cl.Close()
	if terr != nil {
		if ctx.Err() != nil || s.activeMCP.IsStale(m.ID, m.UpdatedAt, snapAllGen) {
			return
		}
		record(false, "probe tools/list: "+terr.Error())
		return
	}
	record(true, "")
	log.Printf("[mcp] health probe %s: ok in %s", m.Name, time.Since(start).Round(time.Millisecond))
}
