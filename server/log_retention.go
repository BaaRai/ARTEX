package server

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Server-log retention deletes persisted backend log rows older than the
// configured window. 0 (the default) keeps them forever, matching traffic
// retention; the in-memory ring is bounded separately.
const (
	settingServerLogRetentionDays = "server_logs_retention_days"
	maxServerLogRetentionDays     = 36500 // 100 years; keeps day arithmetic sane
	serverLogRetentionInterval    = time.Hour
	serverLogRetentionBatch       = 1000
)

// serverLogRetentionDays reads the stored window. Missing, unparseable or
// out-of-range values disable retention rather than guess. ctx bounds the
// setting read so a saturated pool cannot pin the caller past its deadline.
// A failed read also yields 0 here (fail closed for scheduled sweeps); callers
// that must tell a read failure from a disabled window use
// serverLogRetentionDaysErr.
func serverLogRetentionDays(ctx context.Context, pg *db.DB) int {
	days, _ := serverLogRetentionDaysErr(ctx, pg)
	return days
}

// serverLogRetentionDaysErr is serverLogRetentionDays reporting a failed
// setting read instead of folding it into 0.
func serverLogRetentionDaysErr(ctx context.Context, pg *db.DB) (int, error) {
	if pg == nil {
		return 0, nil
	}
	v, ok, err := pg.GetSettingContext(ctx, settingServerLogRetentionDays)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 || n > maxServerLogRetentionDays {
		return 0, nil
	}
	return n, nil
}

// sweepServerLogs applies the stored window once; a no-op when retention is
// off or the database is unavailable. ctx is the run loop's (or request's)
// context, so shutdown and disconnects stop the sweep.
func (s *Server) sweepServerLogs(ctx context.Context, now time.Time) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	days := serverLogRetentionDays(ctx, s.m.pg)
	if days <= 0 {
		return
	}
	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
	n, err := s.m.pg.DeleteLogsBefore(ctx, cutoff, serverLogRetentionBatch)
	if err != nil {
		slog.Error("[logs] retention sweep failed", "days", days, "err", err)
		return
	}
	if n > 0 {
		slog.Info("[logs] retention sweep deleted rows", "deleted", n, "days", days)
	}
}

// runServerLogRetention applies retention at startup and then hourly, so a
// restart enforces a newly shortened window immediately.
func (s *Server) runServerLogRetention(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	s.sweepServerLogs(ctx, time.Now())
	ticker := time.NewTicker(serverLogRetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.sweepServerLogs(ctx, now)
		}
	}
}

// pruneServerLogRetention runs the configured sweep now (Settings "Prune now").
func (s *Server) pruneServerLogRetention(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	days, derr := serverLogRetentionDaysErr(ctx, s.m.pg)
	if derr != nil {
		writeErr(w, 500, "could not read the retention setting: "+derr.Error())
		return
	}
	if days <= 0 {
		writeErr(w, 400, "server log retention is disabled (set server_logs_retention_days)")
		return
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	n, err := s.m.pg.DeleteLogsBefore(ctx, cutoff, serverLogRetentionBatch)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "days": days})
}
