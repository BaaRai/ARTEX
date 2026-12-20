package db

import (
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"
)

// openClaimInstances opens the test database twice — two application instances
// sharing one database — and returns each instance's store for a fresh
// exploration.
func openClaimInstances(t *testing.T) (*DB, *ExplorationStore, *ExplorationStore) {
	t.Helper()
	dsn := testDSN(t)
	a, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := Open(dsn)
	if err != nil {
		t.Fatalf("open second instance: %v", err)
	}
	t.Cleanup(func() { b.Close() })
	expID, err := a.CreateExploration("intent claim lease", "heartbeat, expiry and fencing")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	return a, a.Exploration(expID), b.Exploration(expID)
}

func addClaimIntent(t *testing.T, store *ExplorationStore) int64 {
	t.Helper()
	id, err := store.AddIntent(map[string]any{"summary": "leased"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func claimIntentToken(t *testing.T, store *ExplorationStore, id int64, owner string) (string, int64) {
	t.Helper()
	token, generation, err := store.ClaimIntentToken(id, owner)
	if err != nil || token == "" {
		t.Fatalf("claim by %s: token=%q err=%v", owner, token, err)
	}
	return token, generation
}

// ageClaimHeartbeat moves the intent's last heartbeat age into the past, on the
// database clock the expiry check uses.
func ageClaimHeartbeat(t *testing.T, d *DB, id int64, age time.Duration) {
	t.Helper()
	if _, err := d.Exec(`UPDATE exploration_nodes SET last_heartbeat_at = now() - $2 * INTERVAL '1 second' WHERE id=$1`, id, age.Seconds()); err != nil {
		t.Fatal(err)
	}
}

type claimRow struct {
	state         string
	owner         sql.NullString
	token         sql.NullString
	blockedReason sql.NullString
	heartbeatAge  sql.NullFloat64 // seconds since last_heartbeat_at; NULL when never set
}

func readClaimRow(t *testing.T, d *DB, id int64) claimRow {
	t.Helper()
	var row claimRow
	if err := d.QueryRow(`SELECT state, owner, unclaim_token, blocked_reason, EXTRACT(EPOCH FROM now() - last_heartbeat_at)::float8
FROM exploration_nodes WHERE id=$1`, id).Scan(&row.state, &row.owner, &row.token, &row.blockedReason, &row.heartbeatAge); err != nil {
		t.Fatal(err)
	}
	return row
}

func mustResetRunning(t *testing.T, store *ExplorationStore, want int64) {
	t.Helper()
	n, err := store.ResetRunningIntents()
	if err != nil {
		t.Fatal(err)
	}
	if n != want {
		t.Fatalf("ResetRunningIntents reclaimed %d intents, want %d", n, want)
	}
}

func TestIntentClaimLiveClaimIsNotReclaimed(t *testing.T) {
	d, a, b := openClaimInstances(t)
	id := addClaimIntent(t, a)
	token, _ := claimIntentToken(t, a, id, "work#1")

	row := readClaimRow(t, d, id)
	if row.state != "running" || row.token.String != token || !row.heartbeatAge.Valid {
		t.Fatalf("claim did not start a lease: %+v", row)
	}

	// Neither the claiming instance nor a second instance on the same database
	// may take a live claim over, by reset or by a fresh claim.
	mustResetRunning(t, a, 0)
	mustResetRunning(t, b, 0)
	if other, _, err := b.ClaimIntentToken(id, "work#2"); err != nil || other != "" {
		t.Fatalf("second instance claimed a live intent: token=%q err=%v", other, err)
	}

	// Still live just inside the TTL.
	ageClaimHeartbeat(t, d, id, IntentClaimTTL-10*time.Second)
	mustResetRunning(t, b, 0)

	row = readClaimRow(t, d, id)
	if row.state != "running" || row.token.String != token {
		t.Fatalf("live claim changed: %+v, want running with token %q", row, token)
	}
	if err := a.HeartbeatIntentClaim(id, token); err != nil {
		t.Fatalf("heartbeat of the live claimer: %v", err)
	}
}

func TestIntentClaimExpiredClaimIsReclaimed(t *testing.T) {
	d, a, b := openClaimInstances(t)
	id := addClaimIntent(t, a)
	old, _ := claimIntentToken(t, a, id, "work#1")

	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, b, 1)

	row := readClaimRow(t, d, id)
	if row.state != "open" || row.token.Valid {
		t.Fatalf("expired claim not released: %+v, want open with no token", row)
	}
	fresh, _ := claimIntentToken(t, b, id, "work#2")
	if fresh == old {
		t.Fatal("re-claim reused the previous unclaim token")
	}
	mustResetRunning(t, a, 0) // the new claim is live
}

// Simulate losing a server after its claims and cells are durable, before
// deferred cell cleanup. Restart runs ResetRunningIntents on a fresh store.
func TestIntentClaimRestartReleasesExpiredFrontier(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("restart", "recover abandoned cells", TaskCreateOptions{TaskMode: TaskModeCoverage})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	prior, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer prior.Close()
	store := prior.Exploration(task.ExplorationID)
	stale := addClaimIntent(t, store)
	claimIntentToken(t, store, stale, "lost")
	other := d.Exploration(task.ExplorationID)
	live := addClaimIntent(t, other)
	token, _ := claimIntentToken(t, other, live, "live")
	if _, err := prior.Exec(`INSERT INTO coverage_frontier (task_id,surface,risk_area,intent_id,state,evidence)
VALUES ($1,'unfinished','case-a',$2,'running',''), ($1,'unfinished','case-b',$2,'running',''),
       ($1,'complete','case-a',$2,'verified_clean','saved'), ($1,'active','case-a',$3,'running','')`,
		task.ID, stale, live); err != nil {
		t.Fatal(err)
	}
	if err := prior.Close(); err != nil {
		t.Fatal(err)
	}

	ageClaimHeartbeat(t, d, stale, IntentClaimTTL+time.Second)
	restarted := d.Exploration(task.ExplorationID)
	mustResetRunning(t, restarted, 1)
	if row := readClaimRow(t, d, stale); row.state != "open" || row.token.Valid {
		t.Fatalf("abandoned claim after restart: %+v", row)
	}
	if row := readClaimRow(t, d, live); row.state != "running" || row.token.String != token {
		t.Fatalf("live claim changed on restart: %+v", row)
	}
	var released, active, complete int
	if err := d.QueryRow(`SELECT
    count(*) FILTER (WHERE intent_id=$2 AND state='untested'),
    count(*) FILTER (WHERE intent_id=$3 AND state='running'),
    count(*) FILTER (WHERE intent_id=$2 AND state='verified_clean' AND evidence='saved')
FROM coverage_frontier WHERE task_id=$1`, task.ID, stale, live).Scan(&released, &active, &complete); err != nil {
		t.Fatal(err)
	}
	if released != 2 || active != 1 || complete != 1 {
		t.Fatalf("cells after restart: released=%d live=%d complete=%d, want 2/1/1", released, active, complete)
	}
	mustResetRunning(t, restarted, 0)
}

// A row claimed before the lease columns existed has neither a heartbeat nor a
// token; SetIntentState produces exactly that shape. It counts as expired.
func TestIntentClaimLegacyRunningRowIsReclaimed(t *testing.T) {
	d, a, b := openClaimInstances(t)
	id := addClaimIntent(t, a)
	if err := a.SetIntentState(id, "running"); err != nil {
		t.Fatal(err)
	}
	row := readClaimRow(t, d, id)
	if row.heartbeatAge.Valid || row.token.Valid {
		t.Fatalf("legacy fixture carries lease data: %+v", row)
	}

	mustResetRunning(t, b, 1)
	if row = readClaimRow(t, d, id); row.state != "open" {
		t.Fatalf("legacy running row state=%q, want open", row.state)
	}
	claimIntentToken(t, b, id, "work#1")
}

func TestIntentClaimHeartbeatExtendsLease(t *testing.T) {
	d, a, b := openClaimInstances(t)
	id := addClaimIntent(t, a)
	token, _ := claimIntentToken(t, a, id, "work#1")

	// Past the TTL but not yet taken over: the claimer's heartbeat renews it.
	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	if err := a.HeartbeatIntentClaim(id, token); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	mustResetRunning(t, b, 0)

	row := readClaimRow(t, d, id)
	if row.state != "running" || row.token.String != token {
		t.Fatalf("heartbeat did not keep the claim: %+v", row)
	}
	if !row.heartbeatAge.Valid || row.heartbeatAge.Float64 > 30 {
		t.Fatalf("last_heartbeat_at not renewed: age=%+v", row.heartbeatAge)
	}

	// Without a further heartbeat the same claim does expire.
	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, b, 1)
}

func TestIntentClaimStaleWorkerIsFencedAfterReclaim(t *testing.T) {
	d, a, b := openClaimInstances(t)
	id := addClaimIntent(t, a)
	stale, _ := claimIntentToken(t, a, id, "work#1")

	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, b, 1)

	assertFenced := func(when string) {
		t.Helper()
		before := readClaimRow(t, d, id)
		if err := a.HeartbeatIntentClaim(id, stale); !errors.Is(err, ErrIntentClaimLost) {
			t.Fatalf("%s: stale heartbeat err=%v, want ErrIntentClaimLost", when, err)
		}
		if err := a.SettleIntentClaim(id, stale, "done"); !errors.Is(err, ErrIntentClaimLost) {
			t.Fatalf("%s: stale result write err=%v, want ErrIntentClaimLost", when, err)
		}
		if err := a.SettleIntentClaimBlocked(id, stale, IntentBlockedLLMQuota); !errors.Is(err, ErrIntentClaimLost) {
			t.Fatalf("%s: stale blocked write err=%v, want ErrIntentClaimLost", when, err)
		}
		after := readClaimRow(t, d, id)
		if after.state != before.state || after.token != before.token || after.blockedReason != before.blockedReason {
			t.Fatalf("%s: a rejected stale write changed the intent: %+v -> %+v", when, before, after)
		}
	}
	assertFenced("after takeover, before the re-claim")

	current, _ := claimIntentToken(t, b, id, "work#2")
	ageClaimHeartbeat(t, d, id, time.Minute)
	assertFenced("after the re-claim")
	if row := readClaimRow(t, d, id); row.state != "running" || row.token.String != current || row.heartbeatAge.Float64 < 50 {
		t.Fatalf("stale worker touched the new claim: %+v", row)
	}

	// The current claimer is unaffected and its result write releases the claim.
	if err := b.HeartbeatIntentClaim(id, current); err != nil {
		t.Fatalf("current claimer heartbeat: %v", err)
	}
	if err := b.SettleIntentClaim(id, current, "done"); err != nil {
		t.Fatalf("current claimer result write: %v", err)
	}
	if row := readClaimRow(t, d, id); row.state != "done" || row.token.Valid {
		t.Fatalf("settled intent: %+v, want done with no token", row)
	}
	if err := b.SettleIntentClaim(id, current, "blocked"); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("second settle with a released token err=%v, want ErrIntentClaimLost", err)
	}
}

func TestSettleIntentClaimBlockedAndStateConflict(t *testing.T) {
	d, a, _ := openClaimInstances(t)

	blocked := addClaimIntent(t, a)
	token, _ := claimIntentToken(t, a, blocked, "work#1")
	if err := a.SettleIntentClaimBlocked(blocked, token, IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	if row := readClaimRow(t, d, blocked); row.state != "blocked" || row.blockedReason.String != IntentBlockedLLMQuota || row.token.Valid {
		t.Fatalf("blocked settle: %+v", row)
	}

	// The token is still current but the intent left 'running' through an
	// unfenced path: that is a state conflict, not a lost claim.
	moved := addClaimIntent(t, a)
	token, _ = claimIntentToken(t, a, moved, "work#1")
	if err := a.SetIntentState(moved, "paused"); err != nil {
		t.Fatal(err)
	}
	err := a.SettleIntentClaim(moved, token, "done")
	if !errors.Is(err, ErrIntentStateConflict) || errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("settle of a non-running intent err=%v, want ErrIntentStateConflict", err)
	}
	if row := readClaimRow(t, d, moved); row.state != "paused" {
		t.Fatalf("rejected settle changed the state to %q", row.state)
	}
}

// A completed run whose claim was swept back to 'open' can still settle its
// own result: SettleIntentUnclaimed is the CAS against the swept state — the
// sweep keeps the owner on the row and clears the token — and it must match
// only while no newer claim exists.
func TestSettleIntentUnclaimedSettlesSweptClaim(t *testing.T) {
	d, a, _ := openClaimInstances(t)
	id := addClaimIntent(t, a)
	_, generation := claimIntentToken(t, a, id, "work#1")

	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, a, 1)

	settled, err := a.SettleIntentUnclaimed(id, "work#1", "done", generation)
	if err != nil || !settled {
		t.Fatalf("settle the swept claim: settled=%v err=%v", settled, err)
	}
	var completedAt sql.NullTime
	if err := d.QueryRow(`SELECT completed_at FROM exploration_nodes WHERE id=$1`, id).Scan(&completedAt); err != nil {
		t.Fatal(err)
	}
	if !completedAt.Valid {
		t.Fatal("settled done intent has no completed_at")
	}
	if row := readClaimRow(t, d, id); row.state != "done" || row.token.Valid {
		t.Fatalf("settled intent: %+v, want done with no token", row)
	}
}

// A newer claim on the swept intent fences the previous claimer's settle: the
// CAS matches nothing, so the result stays void and the new claimer reports
// it instead.
func TestSettleIntentUnclaimedRejectsTakenOverClaim(t *testing.T) {
	d, a, b := openClaimInstances(t)
	id := addClaimIntent(t, a)
	_, generation := claimIntentToken(t, a, id, "work#1")

	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, b, 1)
	current, _ := claimIntentToken(t, b, id, "work#2")

	settled, err := a.SettleIntentUnclaimed(id, "work#1", "done", generation)
	if err != nil {
		t.Fatal(err)
	}
	if settled {
		t.Fatal("settled an intent a newer claim holds")
	}
	if row := readClaimRow(t, d, id); row.state != "running" || row.token.String != current {
		t.Fatalf("rejected settle changed the intent: %+v", row)
	}
	// The new claimer's own fenced settle still works.
	if err := b.SettleIntentClaim(id, current, "done"); err != nil {
		t.Fatalf("new claimer result write: %v", err)
	}
}

// The owner fence: a run that is not the intent's last claimer (another worker
// slot or engine instance) cannot settle the swept intent.
func TestSettleIntentUnclaimedRejectsOtherOwner(t *testing.T) {
	d, a, _ := openClaimInstances(t)
	id := addClaimIntent(t, a)
	_, generation := claimIntentToken(t, a, id, "work#1")

	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, a, 1)

	settled, err := a.SettleIntentUnclaimed(id, "work#2", "done", generation)
	if err != nil {
		t.Fatal(err)
	}
	if settled {
		t.Fatal("settled a swept intent owned by another worker")
	}
	if row := readClaimRow(t, d, id); row.state != "open" {
		t.Fatalf("rejected settle changed the intent: %+v", row)
	}
}

// The generation fence: a newer claim under the SAME owner label — two engines
// sharing one database both name their slot work#1 — that was itself swept back
// to open leaves a row identical to one the settling run never released (open,
// no token, same owner), but its claim_generation has moved past the settling
// run's. The CAS matches nothing, so the re-claim keeps its recovery
// opportunity instead of the stale result closing it.
func TestSettleIntentUnclaimedFencesSameOwnerNewerClaim(t *testing.T) {
	d, a, _ := openClaimInstances(t)
	id := addClaimIntent(t, a)
	_, generation := claimIntentToken(t, a, id, "work#1")

	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, a, 1)

	// A second engine's work#1 takes the swept intent over and is swept too.
	_, currentGeneration := claimIntentToken(t, a, id, "work#1")
	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, a, 1)

	// The first run's settle carries the first claim's generation.
	settled, err := a.SettleIntentUnclaimed(id, "work#1", "done", generation)
	if err != nil {
		t.Fatal(err)
	}
	if settled {
		t.Fatal("settled a swept intent a same-owner newer claim had taken over")
	}
	if row := readClaimRow(t, d, id); row.state != "open" {
		t.Fatalf("rejected settle changed the intent: %+v", row)
	}
	// The newer claim's own settle, with its generation, still works.
	settled, err = a.SettleIntentUnclaimed(id, "work#1", "done", currentGeneration)
	if err != nil || !settled {
		t.Fatalf("settle with the current generation: settled=%v err=%v", settled, err)
	}
	if row := readClaimRow(t, d, id); row.state != "done" {
		t.Fatalf("current-generation settle: %+v, want done", row)
	}
}

// The generation fence must also hold against a claim writer that predates
// claim_generation: during a rolling upgrade or rollback an old panel still
// runs the base binary, whose claim statement writes a fresh token and owner
// but does not mention the column. The bump lives in the DB trigger
// (trg_expnodes_claim_generation), so even that legacy claim advances the row
// past the settling run's generation — the stale settle is fenced instead of
// closing the intent and taking the successor's recovery opportunity away.
func TestSettleIntentUnclaimedFencesLegacyClaimWriter(t *testing.T) {
	d, a, _ := openClaimInstances(t)
	id := addClaimIntent(t, a)
	_, generation := claimIntentToken(t, a, id, "work#1")

	// The head run loses its claim and the intent is swept back to open.
	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, a, 1)

	// An old panel re-claims under the same owner label with the base claim
	// statement, which never touches claim_generation.
	legacyClaim := `UPDATE exploration_nodes SET state='running', owner=$1, unclaim_token=$2, last_heartbeat_at=now()
WHERE id=$3 AND exploration_id=$4 AND kind='intent' AND state='open' AND ` + intentReadySQL
	res, err := d.Exec(legacyClaim, "work#1", "legacy-token", id, a.expID)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("legacy claim affected %d rows, want 1", n)
	}

	// The trigger recorded the claim the legacy statement did not announce.
	var currentGeneration int64
	if err := d.QueryRow(`SELECT claim_generation FROM exploration_nodes WHERE id=$1`, id).Scan(&currentGeneration); err != nil {
		t.Fatal(err)
	}
	if currentGeneration != generation+1 {
		t.Fatalf("legacy claim left claim_generation=%d, want %d", currentGeneration, generation+1)
	}

	// The successor is itself swept before the first run attempts settlement.
	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, a, 1)

	// The first run's stale settle matches nothing: the row moved past its
	// generation, so the intent stays open for its next claimer to resume.
	settled, err := a.SettleIntentUnclaimed(id, "work#1", "done", generation)
	if err != nil {
		t.Fatal(err)
	}
	if settled {
		t.Fatal("settled a swept intent a legacy claim writer had taken over")
	}
	if row := readClaimRow(t, d, id); row.state != "open" {
		t.Fatalf("rejected settle changed the intent: %+v", row)
	}
	// The successor's own settle, with the generation the trigger recorded, works.
	settled, err = a.SettleIntentUnclaimed(id, "work#1", "done", currentGeneration)
	if err != nil || !settled {
		t.Fatalf("settle with the current generation: settled=%v err=%v", settled, err)
	}
	if row := readClaimRow(t, d, id); row.state != "done" {
		t.Fatalf("current-generation settle: %+v, want done", row)
	}
}

// A queued rerun fences the stale settle too. A retarget stops the swept intent
// and the rerun endpoint reopens it; neither write is a claim, so without the
// reopen's claim_generation bump the first run's settle — which never saw a
// newer claim — would still match the reopened row and mark it done before the
// requested rerun can claim it. ReopenIntent advances the generation, fencing
// the late settle and keeping the intent on the frontier for the rerun.
func TestSettleIntentUnclaimedFencesReopenWithoutClaim(t *testing.T) {
	d, a, _ := openClaimInstances(t)
	id := addClaimIntent(t, a)
	_, generation := claimIntentToken(t, a, id, "work#1")

	// The head run loses its claim and the intent is swept back to open.
	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, a, 1)

	// A retarget stops the swept intent (SetNodeState: no claim, no bump).
	if err := a.SetNodeState(id, "stopped"); err != nil {
		t.Fatal(err)
	}
	// The operator's rerun reopens it; ReopenIntent bumps the generation.
	reopened, err := a.ReopenIntent(id)
	if err != nil || !reopened {
		t.Fatalf("reopen: reopened=%v err=%v", reopened, err)
	}

	// The first run's settle is fenced by the reopen's generation bump: the
	// intent stays open for the requested rerun instead of closing on the
	// stale result.
	settled, err := a.SettleIntentUnclaimed(id, "work#1", "done", generation)
	if err != nil {
		t.Fatal(err)
	}
	if settled {
		t.Fatal("settled a reopened intent the stale run had claimed before the rerun")
	}
	if row := readClaimRow(t, d, id); row.state != "open" {
		t.Fatalf("rejected settle changed the intent: %+v", row)
	}
	// The rerun's new claim advances the generation and proceeds normally.
	if _, currentGeneration := claimIntentToken(t, a, id, "work#2"); currentGeneration <= generation {
		t.Fatalf("rerun claim generation=%d, want past %d", currentGeneration, generation)
	}
}

// A legacy panel's rerun is fenced too. The base ReopenIntent statement only
// restores the state and never mentions claim_generation, and a reopen is not a
// claim (the token stays NULL, so the trigger's claim branch does not fire), so
// the trigger's reopen branch — not the statement — must advance the generation.
// Otherwise the original run's stale settle would still match the reopened row.
func TestSettleIntentUnclaimedFencesLegacyReopen(t *testing.T) {
	d, a, _ := openClaimInstances(t)
	id := addClaimIntent(t, a)
	_, generation := claimIntentToken(t, a, id, "work#1")

	// The head run loses its claim and a retarget stops the swept intent.
	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, a, 1)
	if err := a.SetNodeState(id, "stopped"); err != nil {
		t.Fatal(err)
	}

	// A legacy panel reopens it with the base statement, which never bumps the
	// generation.
	legacyReopen := `UPDATE exploration_nodes
SET state='open', completed_at=NULL, blocked_reason=NULL
WHERE id=$1 AND exploration_id=$2 AND kind='intent'
  AND state IN ('blocked','exhausted','stopped')`
	res, err := d.Exec(legacyReopen, id, a.expID)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("legacy reopen affected %d rows, want 1", n)
	}

	// The trigger advanced the generation the legacy statement did not announce.
	var currentGeneration int64
	if err := d.QueryRow(`SELECT claim_generation FROM exploration_nodes WHERE id=$1`, id).Scan(&currentGeneration); err != nil {
		t.Fatal(err)
	}
	if currentGeneration != generation+1 {
		t.Fatalf("legacy reopen left claim_generation=%d, want %d", currentGeneration, generation+1)
	}

	// The original run's stale settle is fenced; the intent stays open for the
	// requested rerun instead of closing on the stale result.
	settled, err := a.SettleIntentUnclaimed(id, "work#1", "done", generation)
	if err != nil {
		t.Fatal(err)
	}
	if settled {
		t.Fatal("settled a reopened intent the stale run had claimed before the rerun")
	}
	if row := readClaimRow(t, d, id); row.state != "open" {
		t.Fatalf("rejected settle changed the intent: %+v", row)
	}
}

// A live claim (not yet swept) and a never-claimed intent (no owner) are both
// out of scope for the swept-state CAS.
func TestSettleIntentUnclaimedRejectsLiveAndNeverClaimed(t *testing.T) {
	d, a, _ := openClaimInstances(t)

	live := addClaimIntent(t, a)
	_, liveGeneration := claimIntentToken(t, a, live, "work#1")
	if settled, err := a.SettleIntentUnclaimed(live, "work#1", "done", liveGeneration); err != nil || settled {
		t.Fatalf("settle a live claim: settled=%v err=%v", settled, err)
	}
	if row := readClaimRow(t, d, live); row.state != "running" {
		t.Fatalf("live claim changed: %+v", row)
	}

	never := addClaimIntent(t, a)
	if settled, err := a.SettleIntentUnclaimed(never, "work#1", "done", 0); err != nil || settled {
		t.Fatalf("settle a never-claimed intent: settled=%v err=%v", settled, err)
	}
	if row := readClaimRow(t, d, never); row.state != "open" {
		t.Fatalf("never-claimed intent changed: %+v", row)
	}
}

func TestClaimPausedIntentTokenStartsLease(t *testing.T) {
	d, a, b := openClaimInstances(t)
	id := addClaimIntent(t, a)
	first, _ := claimIntentToken(t, a, id, "work#1")
	if err := a.SettleIntentClaim(id, first, "paused"); err != nil {
		t.Fatal(err)
	}
	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second) // the paused intent's old heartbeat is stale

	token, _, err := a.ClaimPausedIntentToken(id, "chat")
	if err != nil || token == "" || token == first {
		t.Fatalf("claim paused: token=%q first=%q err=%v", token, first, err)
	}
	if again, _, err := b.ClaimPausedIntentToken(id, "chat"); err != nil || again != "" {
		t.Fatalf("second paused claim: token=%q err=%v, want none", again, err)
	}
	mustResetRunning(t, b, 0)
	row := readClaimRow(t, d, id)
	if row.state != "running" || row.token.String != token {
		t.Fatalf("paused claim: %+v", row)
	}
	if !row.owner.Valid || row.owner.String != "chat" {
		t.Fatalf("paused claim owner: %+v, want chat", row.owner)
	}
	if err := a.SettleIntentClaim(id, first, "done"); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("previous run's token err=%v, want ErrIntentClaimLost", err)
	}
}

// The paused claim persists the claimer's owner label, so a completed detached
// run whose claim was swept can settle against the swept state: the CAS matches
// owner+generation, and the human-message run settles under "chat", not under
// the reusable work#N slot that claimed the intent before the pause. Before the
// owner write the swept row kept the old pool owner, the chat run's settle
// matched nothing, and the run's result was discarded even with no successor.
func TestClaimPausedIntentTokenPersistsOwnerForSweptSettle(t *testing.T) {
	d, a, b := openClaimInstances(t)
	id := addClaimIntent(t, a)
	first, _ := claimIntentToken(t, a, id, "work#1")
	if err := a.SettleIntentClaim(id, first, "paused"); err != nil {
		t.Fatal(err)
	}

	chatToken, generation, err := a.ClaimPausedIntentToken(id, "chat")
	if err != nil || chatToken == "" || chatToken == first {
		t.Fatalf("paused claim: token=%q err=%v", chatToken, err)
	}
	if row := readClaimRow(t, d, id); !row.owner.Valid || row.owner.String != "chat" {
		t.Fatalf("paused claim owner: %+v, want chat", row.owner)
	}

	// The chat claim expires and is swept back to open, retaining owner and
	// generation. A second instance may not take it over: no successor.
	ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
	mustResetRunning(t, b, 1)
	if row := readClaimRow(t, d, id); row.state != "open" || row.owner.String != "chat" {
		t.Fatalf("swept chat claim: %+v, want open with owner chat", row)
	}

	// The old pool owner no longer identifies the swept claim.
	if settled, err := a.SettleIntentUnclaimed(id, "work#1", "done", generation); err != nil || settled {
		t.Fatalf("settle under the pre-pause pool owner: settled=%v err=%v, want none", settled, err)
	}
	// The chat run's own owner+generation does.
	if settled, err := a.SettleIntentUnclaimed(id, "chat", "done", generation); err != nil || !settled {
		t.Fatalf("settle under the paused claim's owner: settled=%v err=%v, want settled", settled, err)
	}
	if row := readClaimRow(t, d, id); row.state != "done" {
		t.Fatalf("swept-settle: %+v, want done", row)
	}
}

// A heartbeat racing a takeover of the same expired claim must have exactly one
// winner: either the claim is renewed and stays, or it is taken over and the
// heartbeat is rejected. Both succeeding would be a stolen live claim.
func TestIntentClaimTakeoverRacesHeartbeatAtomically(t *testing.T) {
	d, a, b := openClaimInstances(t)
	id := addClaimIntent(t, a)
	token, _ := claimIntentToken(t, a, id, "work#1")

	var renewed, takenOver int
	for round := range 40 {
		ageClaimHeartbeat(t, d, id, IntentClaimTTL+time.Second)
		var heartbeatErr, resetErr error
		var reclaimed int64
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			heartbeatErr = a.HeartbeatIntentClaim(id, token)
		}()
		go func() {
			defer wg.Done()
			<-start
			reclaimed, resetErr = b.ResetRunningIntents()
		}()
		close(start)
		wg.Wait()
		if resetErr != nil {
			t.Fatal(resetErr)
		}
		row := readClaimRow(t, d, id)
		switch {
		case heartbeatErr == nil && reclaimed == 0:
			renewed++
			if row.state != "running" || row.token.String != token {
				t.Fatalf("round %d: renewed claim is %+v", round, row)
			}
		case errors.Is(heartbeatErr, ErrIntentClaimLost) && reclaimed == 1:
			takenOver++
			if row.state != "open" || row.token.Valid {
				t.Fatalf("round %d: taken-over claim is %+v", round, row)
			}
			token, _ = claimIntentToken(t, a, id, "work#1")
		default:
			t.Fatalf("round %d: heartbeat err=%v with %d reclaimed, want exactly one winner", round, heartbeatErr, reclaimed)
		}
	}
	t.Logf("heartbeat won %d rounds, takeover won %d rounds", renewed, takenOver)
}

// The lease columns reach existing installs through schema.sql, which runs on
// every startup. This replays it on a table stripped back to its pre-upgrade
// shape, inside a transaction that is always rolled back.
func TestIntentClaimColumnsMigrateIdempotently(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // the test never commits

	if _, err := tx.Exec(`ALTER TABLE exploration_nodes DROP COLUMN IF EXISTS last_heartbeat_at, DROP COLUMN IF EXISTS unclaim_token`); err != nil {
		t.Fatalf("simulate old table: %v", err)
	}
	var legacy int64
	if err := tx.QueryRow(`
WITH exp AS (INSERT INTO explorations(description, goal) VALUES ('legacy', 'pre-lease install') RETURNING id)
INSERT INTO exploration_nodes(exploration_id, kind, state, owner)
SELECT id, 'intent', 'running', 'work#1' FROM exp RETURNING id`).Scan(&legacy); err != nil {
		t.Fatalf("insert legacy running intent: %v", err)
	}

	for run := 1; run <= 2; run++ {
		if _, err := tx.Exec(schemaSQL); err != nil {
			t.Fatalf("schema run %d: %v", run, err)
		}
		for col, typ := range map[string]string{"last_heartbeat_at": "timestamp with time zone", "unclaim_token": "text"} {
			var dataType, nullable string
			if err := tx.QueryRow(`SELECT data_type, is_nullable FROM information_schema.columns
WHERE table_schema=current_schema() AND table_name='exploration_nodes' AND column_name=$1`, col).Scan(&dataType, &nullable); err != nil {
				t.Fatalf("schema run %d: column %s: %v", run, col, err)
			}
			if dataType != typ || nullable != "YES" {
				t.Fatalf("schema run %d: column %s is %s nullable=%s, want %s nullable", run, col, dataType, nullable, typ)
			}
		}
		var checks int
		if err := tx.QueryRow(`SELECT count(*) FROM pg_constraint
WHERE conrelid='exploration_nodes'::regclass AND contype='c'
  AND (pg_get_constraintdef(oid) LIKE '%last_heartbeat_at%' OR pg_get_constraintdef(oid) LIKE '%unclaim_token%')`).Scan(&checks); err != nil {
			t.Fatal(err)
		}
		if checks != 0 {
			t.Fatalf("schema run %d: %d CHECK constraints on the lease columns, want none", run, checks)
		}
		var state string
		var heartbeat sql.NullTime
		var token sql.NullString
		if err := tx.QueryRow(`SELECT state, last_heartbeat_at, unclaim_token FROM exploration_nodes WHERE id=$1`, legacy).Scan(&state, &heartbeat, &token); err != nil {
			t.Fatal(err)
		}
		if state != "running" || heartbeat.Valid || token.Valid {
			t.Fatalf("schema run %d: legacy row state=%q heartbeat=%v token=%v, want running with NULL lease columns", run, state, heartbeat, token)
		}
	}
}
