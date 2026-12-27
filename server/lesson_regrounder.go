package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Lesson re-grounding keeps the RSI lesson store aligned with the findings it
// rests on: it advances the grounded evidence version of a lesson whose finding
// is still present but whose evidence moved (so a lesson a traffic-evidence edit
// pushed stale becomes injectable again instead of being stranded), and retires
// a lesson whose only evidence is an orphaned (deleted) finding. The work lives
// in db.RegroundStaleLessons, which holds the finding-evidence advisory lock so
// it never deadlocks with extraction. Cheap and idempotent; runs on the same
// hourly maintenance cadence as traffic retention.
const lessonRegroundInterval = time.Hour

// sweepLessonRegrounding runs one re-grounding pass. It is a no-op when the RSI
// lessons subsystem is entirely off (no selection/injection and no automatic
// emission), so turning lessons off also parks this background mutator.
func (s *Server) sweepLessonRegrounding(ctx context.Context) {
	if rsiLessonsMode() == "off" && !db.AutomaticLessonsEnabled() {
		return
	}
	regrounded, withdrawn, retired, err := s.m.PG().RegroundStaleLessons(ctx)
	if err != nil {
		slog.Error("[rsi] lesson re-grounding sweep failed", "err", err)
		return
	}
	if regrounded > 0 || withdrawn > 0 || retired > 0 {
		slog.Info("[rsi] lesson re-grounding sweep",
			"regrounded", regrounded, "withdrawn", withdrawn, "retired", retired)
	}
}

// runLessonRegrounder re-grounds at startup and then hourly, so a restart
// re-aligns the lesson store without waiting for the first tick.
func (s *Server) runLessonRegrounder(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	s.sweepLessonRegrounding(ctx)
	ticker := time.NewTicker(lessonRegroundInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sweepLessonRegrounding(ctx)
		}
	}
}
