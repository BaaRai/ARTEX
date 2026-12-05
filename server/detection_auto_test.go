package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// Tests of the automatic detection trigger (issue 92): the scheduler hooks, the settings, the cap and the cost
// view. The harness workers are not started unless a test needs them, so the runs stay pending and can be counted.

func autoHarness(t *testing.T) (*detHarness, *Scheduler) {
	t.Helper()
	h := newDetHarness(t, goodAnswers)
	// The tests of this package share one database: leave the automatic trigger as a fresh install has it, before
	// and after, so no setting, run or retest of another test is seen here (or left for the next one).
	reset := func() {
		pg := h.a.s.m.pg
		for _, q := range []string{
			`DELETE FROM settings WHERE key IN ('detection_auto','detection_auto_after_retest','detection_auto_retry','detection_auto_max_concurrent')`,
			`DELETE FROM scheduler_state WHERE key='detection_retest_finished'`,
			`DELETE FROM finding_detections`,
			`DELETE FROM finding_retests`,
			`DELETE FROM agent_triggers`, // another test of the package may have left one enabled
		} {
			if _, err := pg.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
	}
	reset()
	t.Cleanup(func() { h.stop(); reset() })
	sc := newScheduler(h.a.s)
	// The server's own scheduler seeded the watermark when there was no finding yet; move it behind the fixture
	// finding, as a running server would have, so that only findings created after it count.
	evs, err := h.a.s.m.pg.NewFindingsSince(0)
	if err != nil {
		t.Fatal(err)
	}
	var max int64
	for _, e := range evs {
		max = max64(max, e.NodeID)
	}
	if err := h.a.s.m.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(max, 10)); err != nil {
		t.Fatal(err)
	}
	return h, sc
}

func (h *detHarness) setAuto(key string, on bool) {
	h.t.Helper()
	if err := h.a.s.m.pg.SetBool(key, on); err != nil {
		h.t.Fatal(err)
	}
}

func (h *detHarness) autoRuns(finding int64) []*db.FindingDetection {
	h.t.Helper()
	runs, err := h.a.s.m.pg.ListFindingDetections(context.Background(), finding)
	if err != nil {
		h.t.Fatal(err)
	}
	return runs
}

func (h *detHarness) autoCount() int {
	h.t.Helper()
	var n int
	if err := h.a.s.m.pg.QueryRow(`SELECT count(*) FROM finding_detections WHERE trigger_kind='auto'`).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *detHarness) watermark(sc *Scheduler) string { return sc.mustState(schedKeyLastFinding) }

// reproducedRetest records a completed retest with the verdict reproduced (or another), finished a while ago.
func (h *detHarness) retest(finding int64, verdict string) {
	h.t.Helper()
	if _, err := h.a.s.m.pg.Exec(`INSERT INTO finding_retests(finding_id,status,verdict,snapshot,finished_at)
		VALUES ($1,'completed',$2,'{}', now() - interval '10 seconds')`, finding, verdict); err != nil {
		h.t.Fatal(err)
	}
}

func TestAutoDetectionStartsExactlyOneRunPerNewFindingAlsoAcrossRestarts(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAuto, true)
	f := h.extraFinding("auto one")
	sc.step()
	runs := h.autoRuns(f)
	if len(runs) != 1 || runs[0].TriggerKind != "auto" || runs[0].AutoAttempt != 1 || runs[0].Path != "engine" ||
		runs[0].StartedByKind != "system" || runs[0].StartedBySubject != settingDetectionAuto || runs[0].Status != "pending" {
		t.Fatalf("runs after the first tick: %+v", runs)
	}
	if h.autoCount() != 1 {
		t.Fatalf("the fixture finding (older than the watermark) got a run: %d", h.autoCount())
	}
	sc.step() // nothing new
	// A server restart between the finding and the tick: the watermark is persisted, a new scheduler resumes it.
	f2 := h.extraFinding("auto two")
	restarted := newScheduler(h.a.s)
	restarted.init()
	restarted.step()
	if len(h.autoRuns(f2)) != 1 || len(h.autoRuns(f)) != 1 {
		t.Fatalf("after a restart: f=%d f2=%d runs", len(h.autoRuns(f)), len(h.autoRuns(f2)))
	}
	// A crash after the run was made and before the watermark was saved: the replay finds the run it made.
	if err := h.a.s.m.pg.SetSchedState(schedKeyLastFinding, "0"); err != nil {
		t.Fatal(err)
	}
	restarted.step()
	if got := h.autoCount(); got != 3 { // the fixture finding is replayed too, once
		t.Fatalf("automatic runs after a replay of the whole watermark = %d, want 3 (one per finding)", got)
	}
	restarted.step()
	if got := h.autoCount(); got != 3 {
		t.Fatalf("a second replay added runs: %d", got)
	}
}

func TestAutoDetectionIsOffByDefaultAndInertWithTheEngineOff(t *testing.T) {
	h, sc := autoHarness(t)
	f := h.extraFinding("no setting")
	before := h.watermark(sc)
	sc.step()
	if len(h.autoRuns(f)) != 0 {
		t.Fatal("a run started with detection_auto off")
	}
	if h.watermark(sc) == before {
		t.Fatal("the watermark must move with the engine on, so enabling the setting later replays nothing")
	}
	h.setAuto(settingDetectionAuto, true)
	h.a.s.det.enabled = false // ARTEX_DETECTION off: the tick is what it always was
	f2 := h.extraFinding("engine off")
	before = h.watermark(sc)
	sc.step()
	if len(h.autoRuns(f2)) != 0 || h.watermark(sc) != before {
		t.Fatal("with the engine off the scheduler must neither start a run nor touch the watermark with no trigger configured")
	}
	// Enabling the setting later does not replay the finding of the quiet period when the engine was on.
	h.a.s.det.enabled = true
	f3 := h.extraFinding("later")
	sc.step()
	if len(h.autoRuns(f3)) != 1 {
		t.Fatal("a finding after the switch came on got no run")
	}
}

func TestAutoDetectionSkipsFalsePositiveDuplicateAndIgnored(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAuto, true)
	var skipped []int64
	for i, st := range []string{db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored} {
		f := h.extraFinding(fmt.Sprintf("excluded %d", i))
		if _, err := h.a.s.m.pg.SetFindingStatus(f, st); err != nil {
			t.Fatal(err)
		}
		skipped = append(skipped, f)
	}
	kept := h.extraFinding("kept")
	sc.step()
	for _, f := range skipped {
		if len(h.autoRuns(f)) != 0 {
			t.Fatalf("finding %d with an excluded status got a run", f)
		}
	}
	if len(h.autoRuns(kept)) != 1 {
		t.Fatal("the finding with a normal status got no run")
	}
	// A status that changes later is not retried by the scheduler.
	if _, err := h.a.s.m.pg.SetFindingStatus(skipped[0], db.FindingPending); err != nil {
		t.Fatal(err)
	}
	sc.step()
	if len(h.autoRuns(skipped[0])) != 0 {
		t.Fatal("a finding that left an excluded status was retried automatically")
	}
}

func TestAutoDetectionAfterRetestStartsOnlyForReproducedAndWinsOverCreation(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAutoAfterRetest, true)
	if err := h.a.s.m.pg.SetSchedState(schedKeyDetectionRetest, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	created := h.extraFinding("created only")
	fixed, repro, inconclusive := h.extraFinding("fixed"), h.extraFinding("reproduced"), h.extraFinding("inconclusive")
	h.retest(fixed, "fixed")
	h.retest(inconclusive, "inconclusive")
	h.retest(repro, "reproduced")
	sc.step()
	for _, f := range []int64{created, fixed, inconclusive} {
		if len(h.autoRuns(f)) != 0 {
			t.Fatalf("finding %d got a run without a reproduced retest", f)
		}
	}
	runs := h.autoRuns(repro)
	if len(runs) != 1 || runs[0].StartedBySubject != settingDetectionAutoAfterRetest || runs[0].TriggerKind != "auto" {
		t.Fatalf("reproduced finding runs: %+v", runs)
	}
	// Both settings on: after retest only, creation stays quiet.
	h.setAuto(settingDetectionAuto, true)
	both := h.extraFinding("both on")
	sc.step()
	if len(h.autoRuns(both)) != 0 {
		t.Fatal("with both settings on a finding creation started a run")
	}
	h.retest(both, "reproduced")
	sc.step()
	if len(h.autoRuns(both)) != 1 {
		t.Fatal("with both settings on a reproduced retest started no run")
	}
	// The same retest again (a replay of the watermark) adds nothing.
	if err := h.a.s.m.pg.SetSchedState(schedKeyDetectionRetest, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	sc.step()
	if len(h.autoRuns(both)) != 1 || len(h.autoRuns(repro)) != 1 {
		t.Fatal("a replay of the retest watermark made a second run")
	}
}

func TestAutoDetectionRetestWatermarkDoesNotReplayHistoryWhenTheSettingComesOn(t *testing.T) {
	h, sc := autoHarness(t)
	f := h.extraFinding("old retest")
	sc.step() // seeds the retest watermark: the engine is on, the setting is off
	if sc.mustState(schedKeyDetectionRetest) == "" {
		t.Fatal("the retest watermark was not seeded")
	}
	if err := h.a.s.m.pg.SetSchedState(schedKeyDetectionRetest, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	h.retest(f, "reproduced")
	sc.step() // setting off: the watermark moves past the retest without a run
	h.setAuto(settingDetectionAutoAfterRetest, true)
	sc.step()
	if len(h.autoRuns(f)) != 0 {
		t.Fatal("enabling detection_auto_after_retest replayed an earlier retest")
	}
}

func TestAutoDetectionBurstRespectsTheConcurrencyCapAndDropsNothing(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAuto, true)
	if err := h.a.s.m.pg.SetSetting(settingDetectionAutoMax, "1"); err != nil {
		t.Fatal(err)
	}
	const burst = 8
	var ids []int64
	for i := 0; i < burst; i++ {
		ids = append(ids, h.extraFinding(fmt.Sprintf("burst %d", i)))
	}
	sc.step()
	if got := h.autoCount(); got != burst {
		t.Fatalf("a burst of %d findings made %d runs", burst, got)
	}
	h.model.block.Store(true) // every model call waits: the runs that were claimed stay running
	h.startWorkers()          // two workers, cap one
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && h.model.count() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(400 * time.Millisecond) // the second worker has had many polls to take a second run
	var running int
	if err := h.a.s.m.pg.QueryRow(`SELECT count(*) FROM finding_detections WHERE trigger_kind='auto' AND status='running'`).Scan(&running); err != nil {
		t.Fatal(err)
	}
	if running != 1 {
		t.Fatalf("running automatic runs = %d with the cap at 1", running)
	}
	close(h.model.release) // let them all through, one at a time
	for _, f := range ids {
		runs := h.autoRuns(f)
		if len(runs) != 1 {
			t.Fatalf("finding %d: %d runs", f, len(runs))
		}
		h.wait(runs[0].ID, "completed", "failed")
	}
	if peak := h.model.peak.Load(); peak != 1 {
		t.Fatalf("peak concurrent model calls of automatic runs = %d, want 1", peak)
	}
}

func TestAutoDetectionFailureToStartIsIsolated(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAuto, true)
	h.a.s.det.resolveProfile = func(*int64) (int64, error) { return 0, fmt.Errorf("no profile") }
	f := h.extraFinding("no profile")
	before := h.watermark(sc)
	sc.step() // must not panic, must not stall
	if len(h.autoRuns(f)) != 0 {
		t.Fatal("a run was made with no usable profile")
	}
	if h.watermark(sc) == before {
		t.Fatal("a failed start must not hold the watermark (the other triggers would refire)")
	}
	// A finding that no longer exists is not an error either.
	if h.a.s.startAutoDetection(1<<40, settingDetectionAuto, false) {
		t.Fatal("a run was made for a finding that does not exist")
	}
	h.a.s.det.resolveProfile = func(*int64) (int64, error) { return 1, nil }
	if !h.a.s.startAutoDetection(f, settingDetectionAuto, false) {
		t.Fatal("the start did not recover once the profile resolved")
	}
}

// ingestValidator is a configured validation backend that names its ingestion delay.
type ingestValidator struct {
	*fakeValidator
	delay time.Duration
}

func (v ingestValidator) IngestDelay() time.Duration { return v.delay }

func TestAutoDetectionRespectsTheIngestionDelay(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAuto, true)
	f := h.extraFinding("no validator")
	sc.step()
	if r := h.autoRuns(f); len(r) != 1 || r[0].NotBefore != nil {
		t.Fatalf("without a validation workspace the run has no delay: %+v", r)
	}
	h.a.s.detectValidator = ingestValidator{fakeValidator: &fakeValidator{state: "validated"}, delay: 7 * time.Minute}
	g := h.extraFinding("validator")
	start := time.Now()
	sc.step()
	r := h.autoRuns(g)
	if len(r) != 1 || r[0].NotBefore == nil {
		t.Fatalf("with a validation workspace the run carries not_before: %+v", r)
	}
	if d := r[0].NotBefore.Sub(start); d < 6*time.Minute+50*time.Second || d > 7*time.Minute+10*time.Second {
		t.Fatalf("not_before is %s after the tick, want about 7m", d)
	}
	h.startWorkers()
	time.Sleep(300 * time.Millisecond)
	if got := h.autoRuns(g)[0]; got.Status != "pending" {
		t.Fatalf("the run was claimed before its ingestion delay passed: %s", got.Status)
	}
}

func TestAutoDetectionSettingsAndStatusAreVisible(t *testing.T) {
	h, sc := autoHarness(t)
	w := h.a.get("/api/settings")
	var cur map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &cur); err != nil || cur["detection_auto"] != false || cur["detection_auto_after_retest"] != false ||
		cur["detection_auto_max_concurrent"] != float64(1) {
		t.Fatalf("default settings: %v %v", err, cur)
	}
	if w := h.a.do("PUT", "/api/settings", "application/json", `{"detection_auto_max_concurrent":9}`, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("a cap of 9: %d %s", w.Code, w.Body)
	}
	if w := h.a.do("PUT", "/api/settings", "application/json", `{"detection_auto":true,"detection_auto_max_concurrent":2}`, ""); w.Code != http.StatusOK {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	if !h.a.s.m.pg.GetBool(settingDetectionAuto, false) || detectionAutoMax(h.a.s.m.pg) != 2 {
		t.Fatal("the settings were not stored")
	}
	h.extraFinding("counted")
	h.extraFinding("counted too")
	sc.step()
	w = h.a.get("/api/detection/status?task_id=" + strconv.FormatInt(h.a.taskID, 10))
	var st struct {
		Auto struct {
			Trigger string `json:"trigger"`
			Max     int    `json:"max_concurrent"`
			Runs    struct {
				Total   int                     `json:"total"`
				Pending int                     `json:"pending"`
				PerTask []db.DetectionTaskCount `json:"per_task"`
			} `json:"runs"`
		} `json:"auto"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err, w.Body)
	}
	if st.Auto.Trigger != "creation" || st.Auto.Max != 2 || st.Auto.Runs.Total != 2 || st.Auto.Runs.Pending != 2 ||
		len(st.Auto.Runs.PerTask) != 1 || st.Auto.Runs.PerTask[0].TaskID != h.a.taskID || st.Auto.Runs.PerTask[0].Runs != 2 {
		t.Fatalf("status: %+v", st)
	}
}

func max64(a, b int64) int64 {
	if b > a {
		return b
	}
	return a
}

func TestAutoDetectionLongBurstIsHandedOnAcrossTicksWithoutLoss(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAuto, true)
	old := detectionAutoTickBudget
	detectionAutoTickBudget = 0 // every tick handles one finding and stops
	t.Cleanup(func() { detectionAutoTickBudget = old })
	var ids []int64
	for i := 0; i < 3; i++ {
		ids = append(ids, h.extraFinding(fmt.Sprintf("long burst %d", i)))
	}
	for tick, want := range []int{1, 2, 3, 3} {
		sc.step()
		if got := h.autoCount(); got != want {
			t.Fatalf("after tick %d: %d runs, want %d", tick+1, got, want)
		}
	}
	for _, f := range ids {
		if len(h.autoRuns(f)) != 1 {
			t.Fatalf("finding %d: %d runs", f, len(h.autoRuns(f)))
		}
	}
}
