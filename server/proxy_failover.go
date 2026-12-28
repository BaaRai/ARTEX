package server

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
)

// proxyPoolFailoverEvery is how often the active pool entry is checked.
// A failed check moves the global proxy to the next enabled entry that
// passes. A target that bans the scanner is not a reason to switch: the
// check talks to the proxy, not to the target.
const proxyPoolFailoverEvery = 2 * time.Minute

func (s *Server) startProxyPoolFailover() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	go s.runProxyPoolFailover(s.ctx)
}

func (s *Server) runProxyPoolFailover(ctx context.Context) {
	ticker := time.NewTicker(proxyPoolFailoverEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.failoverProxyPool(ctx)
		}
	}
}

// syncSandboxProxy pushes a saved global proxy to the runner. An empty
// setting leaves the runner on the proxy it was started with.
func (s *Server) syncSandboxProxy(ctx context.Context) {
	if s == nil || s.m == nil {
		return
	}
	for {
		raw := s.m.GlobalProxy()
		if raw == "" || s.m.applySandboxProxy(raw) == applyOK {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// failoverProxyPool checks the active pool entry and, when that check fails,
// activates the first other enabled entry whose check passes. If none pass,
// the current proxy stays: task egress must not fall back to a direct
// connection because a proxy is down.
func (s *Server) failoverProxyPool(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	entries, err := s.m.pg.ListProxyPool()
	if err != nil {
		log.Printf("[proxy-pool] failover could not read the pool")
		return
	}
	active, candidates := proxyFailoverPlan(entries)
	if active == nil {
		return
	}
	if s.checkPoolEntry(ctx, *active) {
		return
	}
	log.Printf("[proxy-pool] active entry %d failed its check", active.ID)
	for _, next := range candidates {
		if ctx.Err() != nil {
			return
		}
		if !s.checkPoolEntry(ctx, next) {
			continue
		}
		if _, _, err := s.m.ActivateProxyPoolEntry(next.ID); err != nil {
			log.Printf("[proxy-pool] failover could not activate entry %d", next.ID)
			return
		}
		s.rebuildAgentsForProxy()
		log.Printf("[proxy-pool] switched the global proxy to entry %d", next.ID)
		return
	}
	log.Printf("[proxy-pool] no other pool entry passed its check; the current proxy stays")
}

// proxyFailoverPlan returns the active entry and the enabled entries that
// can replace it, oldest first. Disabled entries and entries with no
// address are left out.
func proxyFailoverPlan(entries []db.ProxyPoolEntry) (*db.ProxyPoolEntry, []db.ProxyPoolEntry) {
	var active *db.ProxyPoolEntry
	var candidates []db.ProxyPoolEntry
	for i := range entries {
		e := entries[i]
		if e.Active {
			cp := e
			active = &cp
			continue
		}
		if e.Enabled && e.Address != "" {
			candidates = append(candidates, e)
		}
	}
	return active, candidates
}

// checkPoolEntry runs the same probe as the manual check and stores the
// result. It returns whether the entry passed. The address is not logged.
func (s *Server) checkPoolEntry(ctx context.Context, e db.ProxyPoolEntry) bool {
	if _, busy := s.proxyChecks.LoadOrStore(e.ID, struct{}{}); busy {
		return e.LastCheckOK != nil && *e.LastCheckOK
	}
	defer s.proxyChecks.Delete(e.ID)

	rawEcho, _, err := s.m.pg.GetSetting(settingProxyCheckURL)
	if err != nil {
		return false
	}
	echo, err := validateProxyCheckURL(rawEcho)
	if err != nil {
		return false
	}
	proxy, err := traffic.ValidateProxyURL(e.Address)
	if err != nil {
		_, _ = s.m.pg.RecordProxyPoolCheck(e.ID, e.Address, e.UpdatedAt, false, nil)
		return false
	}
	checkCtx, cancel := context.WithTimeout(ctx, proxyCheckTimeout)
	defer cancel()
	pace := echo
	if pace == nil {
		pace = proxyCheckPaceURL(e.ID)
	}
	res, err := egress.Do(egress.Current(), checkCtx, pace, func() (proxyCheckResult, error) {
		return probeProxy(checkCtx, proxy, echo), nil
	})
	if err != nil {
		res = proxyCheckResult{OK: false}
	}
	var egressIP *string
	if res.EgressIP != "" {
		egressIP = &res.EgressIP
	}
	if _, err := s.m.pg.RecordProxyPoolCheck(e.ID, e.Address, e.UpdatedAt, res.OK, egressIP); err != nil {
		log.Printf("[proxy-pool] check of entry %d was not stored", e.ID)
	}
	log.Printf("[proxy-pool] checked entry %d: ok=%t", e.ID, res.OK)
	return res.OK
}
