package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/mkilijanek/artex/db"
)

// The automatic detection trigger (issue #92, section 4.6 of the epic 87). Two settings, both default off and
// both inert unless ARTEX_DETECTION=on:
//
//   - detection_auto: a run starts for each new finding, from the scheduler's own finding watermark (none is added);
//   - detection_auto_after_retest: a run starts when a retest of the finding completes with the verdict
//     reproduced, and not on finding creation. With both on, only this one applies.
//
// An automatic run is an engine run (server-run, no tools, queued): the creation is one transaction and never
// calls a model, so the scheduler tick stays short. Exactly one run per finding comes from the storage rule (at
// most one automatic run that is active or completed, one per attempt number), so a restart that replays a
// finding finds the run it already made. What bounds the cost is the claim, not the creation: a finding is never
// dropped because of load, its run waits as pending until fewer than detection_auto_max_concurrent automatic runs
// are running. The runs never reach the planner or a worker.
const (
	settingDetectionAuto            = "detection_auto"
	settingDetectionAutoAfterRetest = "detection_auto_after_retest"
	settingDetectionAutoMax         = "detection_auto_max_concurrent"
	settingDetectionAutoRetry       = "detection_auto_retry"

	detectionAutoMaxDefault = 1
	detectionAutoMaxLimit   = 4

	// schedKeyDetectionRetest is the watermark of the after-retest mode: the finish time of the last reproduced
	// retest looked at. The finding watermark cannot serve it (a retest does not create a finding).
	schedKeyDetectionRetest = "detection_retest_finished"

	// A run started by the scheduler gets this much time, a tick at most detectionAutoTickBudget before it hands
	// the rest of a burst to the next tick.
	detectionAutoStartTimeout = 30 * time.Second
	detectionAutoRetestWindow = 24 * time.Hour
	detectionAutoRetestSettle = 2 * time.Second
	detectionAutoRetestBatch  = 200

	// detectionIngestDelayDefault applies when validation is configured but the validator does not name its delay.
	detectionIngestDelayDefault = 10 * time.Minute
)

// detectionAutoTickBudget is how long one scheduler tick spends on starting runs before it hands the rest of a
// burst of findings to the next tick (a variable for the test).
var detectionAutoTickBudget = 15 * time.Second

// detectionAutoConfig is what the settings say right now. Creation already has the precedence applied.
type detectionAutoConfig struct {
	Creation    bool // start on finding creation (false when AfterRetest is on)
	AfterRetest bool // start after a reproduced retest
	Retry       bool // a later trigger may start a new attempt when the earlier ones failed or were stopped
	Max         int  // automatic runs that may run at once
}

func (s *Server) detectionAutoConfig() detectionAutoConfig {
	pg := s.m.pg
	c := detectionAutoConfig{
		Creation:    pg.GetBool(settingDetectionAuto, false),
		AfterRetest: pg.GetBool(settingDetectionAutoAfterRetest, false),
		Retry:       pg.GetBool(settingDetectionAutoRetry, false),
		Max:         detectionAutoMax(pg),
	}
	if c.AfterRetest {
		c.Creation = false
	}
	return c
}

func detectionAutoMax(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingDetectionAutoMax)
	if !ok {
		return detectionAutoMaxDefault
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 || n > detectionAutoMaxLimit {
		return detectionAutoMaxDefault
	}
	return n
}

// detectionAutoLive is the switch of the whole mechanism: the environment switch of the engine.
func (s *Server) detectionAutoLive() bool { return s.det != nil && s.det.enabled }

// autoIngestDelay is the ingestion delay of an automatic run: with a validation workspace configured, a run does
// not start before the telemetry of the attack can have been ingested, or its rules would record a false
// telemetry gap. Without a workspace nothing is validated and there is no delay (0).
func (s *Server) autoIngestDelay() time.Duration {
	if !s.detectionValidatorEnabled() {
		return 0
	}
	if d, ok := s.detectValidator.(interface{ IngestDelay() time.Duration }); ok && d.IngestDelay() > 0 {
		return d.IngestDelay()
	}
	return detectionIngestDelayDefault
}

func (s *Server) autoNotBefore(now time.Time) *time.Time {
	d := s.autoIngestDelay()
	if d <= 0 {
		return nil
	}
	t := now.Add(d)
	return &t
}

// startAutoDetection starts the automatic run of a finding. It never panics, never blocks for long and reports
// nothing but a log line (fixed text and ids, never finding or model text): a failure must not stop the scheduler
// or the other triggers. It reports whether it made a new run.
func (s *Server) startAutoDetection(findingID int64, subject string, retry bool) (created bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[detect] automatic start for finding=%d panicked", findingID)
			created = false
		}
	}()
	ctx, cancel := context.WithTimeout(s.ctx, detectionAutoStartTimeout)
	defer cancel()
	pg := s.m.pg
	f, err := pg.GetFinding(findingID)
	if err != nil {
		log.Printf("[detect] automatic start for finding=%d failed: read the finding", findingID)
		return false
	}
	if f == nil {
		return false
	}
	// A cheap early look; the database checks the status again under the finding's lock.
	switch f.Status {
	case db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored:
		return false
	}
	if code, msg := s.det.engineStartRefusal(f.TaskID); code != 0 {
		log.Printf("[detect] automatic start for finding=%d skipped: %s", findingID, msg)
		return false
	}
	_, _, made, err := pg.CreateFindingDetection(ctx, db.CreateDetectionInput{
		FindingID: findingID, Path: "engine", TriggerKind: "auto", AutoNext: true, AutoRetry: retry,
		StartedByKind: "system", StartedBySubject: subject, NotBefore: s.autoNotBefore(time.Now()),
	})
	var limit *db.DetectionLimitError
	switch {
	case err == nil:
	case errors.Is(err, db.ErrDetectionAutoExcluded), errors.Is(err, db.ErrDetectionAutoRunExists), errors.Is(err, db.ErrFindingNotFound):
		return false // expected: excluded status, already has its automatic run, gone
	case errors.Is(err, db.ErrDetectionRunLimit), errors.Is(err, db.ErrDetectionArchiveActive), errors.As(err, &limit):
		log.Printf("[detect] automatic start for finding=%d refused: %v", findingID, err)
		return false
	default:
		log.Printf("[detect] automatic start for finding=%d failed: %v", findingID, err)
		return false
	}
	if made {
		s.det.notify()
	}
	return made
}

// autoDetectFinding is the finding half of the trigger, called by the scheduler for one event of the shared
// finding watermark, after the custom triggers of that event ran. ids maps the node ids of the tick to finding ids.
func (sc *Scheduler) autoDetectFinding(cfg detectionAutoConfig, ids map[int64]int64, nodeID int64) {
	if !cfg.Creation {
		return
	}
	if id, ok := ids[nodeID]; ok {
		sc.s.startAutoDetection(id, settingDetectionAuto, cfg.Retry)
	}
}

// autoDetectRetests is the after-retest half: it looks for retests that completed with the verdict reproduced
// since its own watermark and starts a run for each, when the setting is on. The watermark advances whenever the
// engine is on (setting or not), so enabling the setting later does not replay history, and it never reaches back
// further than a day. A restart is safe because the watermark is persisted and a replay finds the existing run.
func (sc *Scheduler) autoDetectRetests() {
	s := sc.s
	if !s.detectionAutoLive() {
		return
	}
	now := time.Now()
	raw := sc.mustState(schedKeyDetectionRetest)
	wm, err := time.Parse(time.RFC3339Nano, raw)
	if raw == "" || err != nil {
		_ = sc.pg.SetSchedState(schedKeyDetectionRetest, now.UTC().Format(time.RFC3339Nano))
		return
	}
	if floor := now.Add(-detectionAutoRetestWindow); wm.Before(floor) {
		wm = floor
	}
	ctx, cancel := context.WithTimeout(s.ctx, detectionAutoStartTimeout)
	defer cancel()
	rs, err := sc.pg.ReproducedRetestsSince(ctx, wm, detectionAutoRetestSettle, detectionAutoRetestBatch)
	if err != nil {
		log.Printf("[detect] automatic trigger could not read the retests")
		return
	}
	if len(rs) == 0 {
		return
	}
	cfg := s.detectionAutoConfig()
	start := time.Now()
	last := wm
	for _, r := range rs {
		if cfg.AfterRetest {
			if time.Since(start) > detectionAutoTickBudget && last.After(wm) {
				break
			}
			s.startAutoDetection(r.FindingID, settingDetectionAutoAfterRetest, cfg.Retry)
		}
		last = r.FinishedAt
	}
	if last.After(wm) {
		if err := sc.pg.SetSchedState(schedKeyDetectionRetest, last.UTC().Format(time.RFC3339Nano)); err != nil {
			log.Printf("[detect] automatic trigger could not save its retest watermark")
		}
	}
}

// autoDetectIDs maps the node ids of a tick's findings to finding ids, in one query.
func (sc *Scheduler) autoDetectIDs(events []db.TaskEvent) (map[int64]int64, bool) {
	nodes := make([]int64, 0, len(events))
	for _, e := range events {
		nodes = append(nodes, e.NodeID)
	}
	ctx, cancel := context.WithTimeout(sc.s.ctx, detectionAutoStartTimeout)
	defer cancel()
	ids, err := sc.pg.FindingIDsByNode(ctx, nodes)
	if err != nil {
		log.Printf("[detect] automatic trigger could not map %d new finding(s); trying again on the next tick", len(events))
		return nil, false
	}
	return ids, true
}

// detectionAutoStatus is the "auto" block of GET /api/detection/status: the settings in force, the cap and the
// visible cost (runs in total and per task).
func (s *Server) detectionAutoStatus(ctx context.Context, taskID int64) (map[string]any, error) {
	cfg := s.detectionAutoConfig()
	counts, err := s.m.pg.DetectionAutoRunCounts(ctx, taskID)
	if err != nil {
		return nil, err
	}
	raw := s.m.pg.GetBool(settingDetectionAuto, false)
	trigger := "off"
	switch {
	case cfg.AfterRetest:
		trigger = "after_retest"
	case cfg.Creation:
		trigger = "creation"
	}
	out := map[string]any{
		"detection_auto": raw, "detection_auto_after_retest": s.m.pg.GetBool(settingDetectionAutoAfterRetest, false),
		"detection_auto_retry": cfg.Retry, "max_concurrent": cfg.Max, "trigger": trigger, "runs": counts,
	}
	out["ingestion_delay_seconds"] = int64(s.autoIngestDelay() / time.Second)
	return out, nil
}

// patchDetectionAutoSettings validates and stores the settings of the trigger from a PUT /api/settings body. Nothing
// is stored when a value is refused. It returns the text of the refusal, or "".
func (s *Server) patchDetectionAutoSettings(auto, afterRetest, retry *bool, max *int) (string, error) {
	if max != nil && (*max < 1 || *max > detectionAutoMaxLimit) {
		return fmt.Sprintf("detection_auto_max_concurrent must be between 1 and %d", detectionAutoMaxLimit), nil
	}
	pg := s.m.pg
	for key, v := range map[string]*bool{settingDetectionAuto: auto, settingDetectionAutoAfterRetest: afterRetest, settingDetectionAutoRetry: retry} {
		if v == nil {
			continue
		}
		if err := pg.SetBool(key, *v); err != nil {
			return "", err
		}
	}
	if max != nil {
		if err := pg.SetSetting(settingDetectionAutoMax, strconv.Itoa(*max)); err != nil {
			return "", err
		}
	}
	return "", nil
}
