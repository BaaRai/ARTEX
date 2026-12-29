package db

import (
	"reflect"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// TestTaskRateCapRoundTrip checks that a task created with caps reads them back
// exactly, and a task created without caps reads them back as nil (off).
func TestTaskRateCapRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	off, err := d.CreateTaskWithOptions("rate cap off", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(off.ID)
	if off.RateCap != nil || off.MutationCap != nil {
		t.Fatalf("default caps = %+v / %+v, want nil", off.RateCap, off.MutationCap)
	}

	rc := &ratecap.RateCap{RunRPS: 2, RunBurst: 4, HostRPS: 1, HostBurst: 2, MaxWait: 3 * time.Second}
	mc := &ratecap.MutationCap{Window: 30 * time.Second, Max: 5, Pause: 2 * time.Minute}
	capped, err := d.CreateTaskWithOptions("rate cap on", "goal", TaskCreateOptions{RateCap: rc, MutationCap: mc})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(capped.ID)

	loaded := taskByID(t, d, capped.ID)
	if loaded.RateCap == nil || !reflect.DeepEqual(*loaded.RateCap, *rc) {
		t.Fatalf("loaded rate cap = %+v, want %+v", loaded.RateCap, rc)
	}
	if loaded.MutationCap == nil || !reflect.DeepEqual(*loaded.MutationCap, *mc) {
		t.Fatalf("loaded mutation cap = %+v, want %+v", loaded.MutationCap, mc)
	}

	offLoaded := taskByID(t, d, off.ID)
	if offLoaded.RateCap != nil || offLoaded.MutationCap != nil {
		t.Fatalf("reloaded off caps = %+v / %+v, want nil", offLoaded.RateCap, offLoaded.MutationCap)
	}
}

// TestTaskRateCapInvalidRejected checks that an invalid cap is refused at
// creation rather than stored.
func TestTaskRateCapInvalidRejected(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	// A negative run rate is invalid.
	if _, err := d.CreateTaskWithOptions("bad rate cap", "goal", TaskCreateOptions{
		RateCap: &ratecap.RateCap{RunRPS: -1},
	}); err == nil {
		t.Fatal("negative RunRPS was accepted, want error")
	}
	// A configured window with a negative count is invalid (a bare zero cap is
	// off and allowed, so give it a positive window to make it a real cap).
	if _, err := d.CreateTaskWithOptions("bad mutation cap", "goal", TaskCreateOptions{
		MutationCap: &ratecap.MutationCap{Window: 30 * time.Second, Max: -1},
	}); err == nil {
		t.Fatal("negative mutation Max was accepted, want error")
	}
}

// TestTaskRateCapUnreadableIsAnError checks that a stored cap that is valid
// JSONB but cannot be read into the cap type is an error, not a silent off.
func TestTaskRateCapUnreadableIsAnError(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("unreadable cap", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	// Valid JSONB (an array), but it does not unmarshal into a RateCap struct.
	if _, err := d.Exec(`UPDATE tasks SET rate_cap='[1,2,3]'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetTask(task.ID); err == nil {
		t.Fatal("an unreadable stored rate_cap must be an error, not a silent off")
	}
}

func taskByID(t *testing.T, d *DB, id int64) *Task {
	t.Helper()
	task, err := d.GetTask(id)
	if err != nil || task == nil {
		t.Fatalf("GetTask(%d) = %v, %v", id, task, err)
	}
	return task
}

// TestTaskArchiveRateCapSurvives checks that a task's caps come back after an
// archive and restore, even when the live row has been cleared in between.
func TestTaskArchiveRateCapSurvives(t *testing.T) {
	d := openTargetDB(t)
	rc := &ratecap.RateCap{RunRPS: 3, RunBurst: 6, MaxWait: time.Second}
	mc := &ratecap.MutationCap{Window: time.Minute, Max: 4, Pause: 90 * time.Second}
	task := targetTask(t, d, TaskCreateOptions{RateCap: rc, MutationCap: mc})

	id, snapshot, records := archiveTargetTask(t, d, task.ID)
	// Clear the live row's caps so the restore has to put them back from the
	// archived snapshot rather than leaving a value already present.
	if _, err := d.Exec(`UPDATE tasks SET rate_cap=NULL, mutation_cap=NULL WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(id); err != nil {
		t.Fatal(err)
	}
	if job, err := d.ClaimTaskArchiveJob(t.Context()); err != nil || job == nil || job.ID != id {
		t.Fatalf("restore claim = %+v, %v", job, err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(id, snapshot, 0, records); err != nil {
		t.Fatal(err)
	}
	live := taskByID(t, d, task.ID)
	if live.RateCap == nil || !reflect.DeepEqual(*live.RateCap, *rc) {
		t.Fatalf("restored rate cap = %+v, want %+v", live.RateCap, rc)
	}
	if live.MutationCap == nil || !reflect.DeepEqual(*live.MutationCap, *mc) {
		t.Fatalf("restored mutation cap = %+v, want %+v", live.MutationCap, mc)
	}
}
