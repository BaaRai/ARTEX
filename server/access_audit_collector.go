package server

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Autumn-27/artex/accessaudit"
	"github.com/Autumn-27/artex/sandbox"
)

// The runner is authenticated and owns task attribution. There is deliberately
// no public ingest route that accepts worker-supplied task/run/tool identities.
type dockerAuditCollector struct {
	store    *accessaudit.Store
	runner   sandbox.AuditClient
	syncMu   sync.Mutex
	mu       sync.Mutex
	after    string
	status   string
	lastSync time.Time
}

func (s *Server) startDockerAuditCollector() {
	runner, ok := s.sandboxClient.(sandbox.AuditClient)
	if !ok || s.m.audit == nil || s.sandboxMode != sandbox.ModeRequired {
		return
	}
	c := &dockerAuditCollector{store: s.m.audit, runner: runner, status: "starting"}
	s.auditCollector = c
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
			_ = c.sync(ctx)
			cancel()
			select {
			case <-s.ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

func (c *dockerAuditCollector) sync(ctx context.Context) (err error) {
	if !c.syncMu.TryLock() {
		return nil
	}
	defer c.syncMu.Unlock()
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if err != nil {
			c.status = "unavailable"
		} else {
			c.status = "collecting"
			c.lastSync = time.Now().UTC()
		}
	}()
	tasks, err := c.runner.AuditTasks(ctx, c.after)
	if err != nil {
		return err
	}
	c.after = tasks.Next // rotate fairly even when one task or page is unavailable
	for _, taskID := range tasks.Tasks {
		if sandbox.ValidateTaskID(taskID) != nil {
			err = errors.New("invalid runner task identity")
			continue
		}
		source := "docker:" + taskID
		cursor, e := c.store.ImportCursor(ctx, source)
		if e != nil {
			err = e
			continue
		}
		// Bound per-task work; the next cycle continues from the committed cursor.
		for i := 0; i < 4; i++ {
			page, e := c.runner.ReadTaskAudit(ctx, taskID, cursor)
			if e != nil {
				err = e
				break
			}
			for j := range page.Records {
				event := &page.Records[j].Event
				event.Identity = accessaudit.Identity{TaskID: taskID}
				event.Source = "docker_egress"
				event.Tool = ""
			}
			if page.Cursor == cursor && len(page.Records) == 0 && !page.Gap {
				break
			}
			e = c.store.Import(ctx, source, cursor, page.Cursor, page.Records, page.Gap)
			if e != nil {
				err = e
				break
			}
			cursor = page.Cursor
			if !page.More {
				break
			}
		}
	}
	return err
}

func (c *dockerAuditCollector) health() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]any{"state": c.status, "last_sync_at": c.lastSync}
}
