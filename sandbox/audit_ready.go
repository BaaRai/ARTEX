package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Require the new proxy's proof of initialization before starting a worker.
// Old images or stale CA files must not silently disable Docker URL auditing.
func (b *DockerBackend) waitTaskAudit(ctx context.Context, taskID, configID string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		root, err := os.OpenRoot(b.localAuditDir(taskID))
		if err == nil {
			raw, readErr := rootRead(root, auditHealthFile, 4096)
			var health auditHealth
			if readErr == nil && json.Unmarshal(raw, &health) == nil && health.ConfigID == configID && health.Failures == 0 {
				_, err = rootRead(root, AuditCABundle, 1<<20)
				root.Close()
				if err == nil {
					return nil
				}
			} else {
				root.Close()
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("task audit not ready (rebuild runner and egress-proxy images): %w", ctx.Err())
		case <-tick.C:
		}
	}
}
