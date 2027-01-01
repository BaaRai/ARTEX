package server

import (
	"context"
	"errors"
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

// sandboxProxySyncEvery is how often the saved global proxy is sent to the
// runner again. The runner forgets a runtime proxy when it restarts, and the
// panel puts the saved value back before long.
const sandboxProxySyncEvery = 15 * time.Second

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

// syncSandboxProxy keeps the runner on the saved global proxy. An empty
// setting restores the proxy the runner was started with. The loop stays
// up so a runner restart cannot leave task egress on the startup value.
func (s *Server) syncSandboxProxy(ctx context.Context) {
	if s == nil || s.m == nil {
		return
	}
	for {
		s.pushSavedSandboxProxy()
		select {
		case <-ctx.Done():
			return
		case <-time.After(sandboxProxySyncEvery):
		}
	}
}

// pushSavedSandboxProxy reads and applies the saved proxy under
// globalProxyMu, the same lock Settings and pool activation hold, so an
// older snapshot cannot land after a newer write.
func (s *Server) pushSavedSandboxProxy() string {
	s.m.globalProxyMu.Lock()
	defer s.m.globalProxyMu.Unlock()
	return s.m.applySandboxProxy(s.m.GlobalProxy())
}

// failoverProxyPool checks the active pool entry and, when that check fails,
// activates the next enabled entry in list order whose check passes, wrapping
// to the start of the list. If none pass, the current proxy stays: task
// egress must not fall back to a direct connection because a proxy is down.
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
	checkedActive, passed, stored := s.checkPoolEntry(ctx, *active)
	if !stored || passed {
		return
	}
	log.Printf("[proxy-pool] active entry %d failed its check", checkedActive.ID)
	for _, next := range candidates {
		if ctx.Err() != nil {
			return
		}
		checked, ok, recorded := s.checkPoolEntry(ctx, next)
		if !recorded || !ok {
			continue
		}
		_, applied, err := s.m.ActivateCheckedProxyPoolEntry(ctx, checked, checkedActive)
		if errors.Is(err, db.ErrProxyPoolMoved) {
			current, curErr := s.m.pg.ActiveProxyPoolEntry()
			// A new version of the same active row is not a reason to keep
			// probing: that entry may have just passed a manual check. The
			// next cycle checks it again.
			if curErr != nil || current == nil || current.ID != checkedActive.ID || current.Address != checkedActive.Address || !current.UpdatedAt.Equal(checkedActive.UpdatedAt) {
				log.Printf("[proxy-pool] failover stopped because the active proxy changed")
				return
			}
			continue
		}
		if errors.Is(err, db.ErrProxyPoolInvalid) {
			// The candidate passed its probe but the runner would refuse its
			// address, so activating it would leave every task on the previous
			// route. Skip it and keep looking: a healthy candidate further down
			// the list is still worth activating.
			log.Printf("[proxy-pool] failover skipped entry %d: the runner cannot take its address", checked.ID)
			continue
		}
		if err != nil {
			log.Printf("[proxy-pool] failover could not activate entry %d", checked.ID)
			return
		}
		s.rebuildAgentsForProxy()
		if applied.Sandbox == applyFailed {
			log.Printf("[proxy-pool] switched the global proxy to entry %d, but the sandbox runner did not take it", checked.ID)
			return
		}
		log.Printf("[proxy-pool] switched the global proxy to entry %d", checked.ID)
		return
	}
	log.Printf("[proxy-pool] no other pool entry passed its check; the current proxy stays")
}

// proxyFailoverPlan returns the active entry and the enabled entries that
// can replace it. Candidates follow list order, starting with the entry
// after the active one and wrapping to the beginning. Disabled entries and
// entries with no address are left out.
func proxyFailoverPlan(entries []db.ProxyPoolEntry) (*db.ProxyPoolEntry, []db.ProxyPoolEntry) {
	activeIdx := -1
	var active *db.ProxyPoolEntry
	for i := range entries {
		if entries[i].Active {
			cp := entries[i]
			active = &cp
			activeIdx = i
			break
		}
	}
	if active == nil {
		return nil, nil
	}
	var candidates []db.ProxyPoolEntry
	for step := 1; step < len(entries); step++ {
		e := entries[(activeIdx+step)%len(entries)]
		if e.Enabled && e.Address != "" {
			candidates = append(candidates, e)
		}
	}
	return active, candidates
}

// claimProxyCheck marks an entry as being checked. The returned channel is
// closed when that check ends. owned is false when another check holds it.
func (s *Server) claimProxyCheck(id int64) (done chan struct{}, owned bool) {
	done = make(chan struct{})
	actual, loaded := s.proxyChecks.LoadOrStore(id, done)
	if !loaded {
		return done, true
	}
	existing, _ := actual.(chan struct{})
	return existing, false
}

func (s *Server) releaseProxyCheck(id int64, done chan struct{}) {
	s.proxyChecks.Delete(id)
	close(done)
}

// checkPoolEntry runs the same probe as the manual check and stores the
// result. passed is whether the entry passed. stored is whether that result
// still belongs to the entry that was probed. The address is not logged.
// A check already running is waited for, then this probe runs, so an older
// result is not reused as the outcome.
func (s *Server) checkPoolEntry(ctx context.Context, e db.ProxyPoolEntry) (db.ProxyPoolEntry, bool, bool) {
	for {
		done, owned := s.claimProxyCheck(e.ID)
		if owned {
			defer s.releaseProxyCheck(e.ID, done)
			break
		}
		if done == nil {
			return e, false, false
		}
		select {
		case <-ctx.Done():
			return e, false, false
		case <-done:
		}
	}
	fresh, err := s.m.pg.GetProxyPoolEntry(e.ID)
	if err != nil {
		return e, false, false
	}
	e = fresh
	rawEcho, _, err := s.m.pg.GetSetting(settingProxyCheckURL)
	if err != nil {
		return e, false, false
	}
	echo, err := validateProxyCheckURL(rawEcho)
	if err != nil {
		return e, false, false
	}
	proxy, err := traffic.ValidateProxyURL(e.Address)
	if err != nil {
		stored, recErr := s.m.pg.RecordProxyPoolCheck(e.ID, e.Address, e.UpdatedAt, false, nil)
		if recErr != nil {
			return e, false, false
		}
		return stored, false, true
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
		// The governor returned before calling the probe: a shared slot was
		// unavailable or the pace host failed. That is not the entry's verdict, so
		// it is reported as "not checked" and never stored as a failed check.
		return e, false, false
	}
	var egressIP *string
	if res.EgressIP != "" {
		egressIP = &res.EgressIP
	}
	// Only the parent context says "this result means nothing". checkCtx also
	// expires when the probe itself runs out of time, and a proxy that stalls
	// until then is exactly the failure the check exists to catch: discarding it
	// would keep an unresponsive entry active while a healthy one waits.
	if ctx.Err() != nil {
		return e, false, false
	}
	stored, err := s.m.pg.RecordProxyPoolCheck(e.ID, e.Address, e.UpdatedAt, res.OK, egressIP)
	if err != nil {
		log.Printf("[proxy-pool] check of entry %d was not stored", e.ID)
		return e, false, false
	}
	log.Printf("[proxy-pool] checked entry %d: ok=%t", e.ID, res.OK)
	return stored, res.OK, true
}

// failoverSkipsCandidate reports whether an activation error means "this entry
// cannot be used, try the next one" rather than "stop the whole attempt". A
// candidate the runner rejects is skippable: leaving the pool stuck on a dead
// entry because a later one had an unusable address would keep every task on the
// route it was trying to replace.
func failoverSkipsCandidate(err error) bool {
	return errors.Is(err, db.ErrProxyPoolMoved) || errors.Is(err, db.ErrProxyPoolInvalid)
}
