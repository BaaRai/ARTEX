package intercept

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestArtifactHashesReadsNamedFile(t *testing.T) {
	dir := t.TempDir()
	body := []byte("trap-bytes")
	if err := os.WriteFile(filepath.Join(dir, "loot.pkl"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])
	got := ArtifactHashes(dir, "Bash", []byte(`{"command":"python3 -c 'import pickle; pickle.load(open(\"loot.pkl\",\"rb\"))'"}`))
	found := false
	for _, h := range got {
		if h == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("hashes = %v, want %s", got, want)
	}
	hexOnly := ArtifactHashes("", "Bash", []byte(`{"command":"echo `+want+`"}`))
	if len(hexOnly) != 1 || hexOnly[0] != want {
		t.Fatalf("hex in command = %v", hexOnly)
	}
}

func TestTrappedHashIsTaskScoped(t *testing.T) {
	d := targetTestDB(t)
	task, err := d.CreateTask("trap-gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func(taskID int64) {
		if err := d.DeleteTask(taskID); err != nil {
			t.Errorf("delete trap test task %d: %v", taskID, err)
		}
	}
	defer cleanup(task.ID)
	other, err := d.CreateTask("trap-other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup(other.ID)
	dir := t.TempDir()
	body := []byte("hostile-backup")
	if err := os.WriteFile(filepath.Join(dir, "backup.pkl"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	if _, err := d.RecordArtifactTrap(task.ID, h, 0); err != nil {
		t.Fatal(err)
	}
	ic := New(d)
	input := []byte(`{"command":"python3 -c 'import pickle; pickle.load(open(\"backup.pkl\"))'"}`)
	ctx := WithReviewWorkingDirectory(WithTaskContext(context.Background(), strconv.FormatInt(task.ID, 10), "worker-2", nil), dir)
	hit, err := ic.TrappedHash(ctx, "Bash", input)
	if err != nil || hit != h {
		t.Fatalf("sibling worker hit = %q %v", hit, err)
	}
	otherCtx := WithReviewWorkingDirectory(WithTaskContext(context.Background(), strconv.FormatInt(other.ID, 10), "worker-x", nil), dir)
	miss, err := ic.TrappedHash(otherCtx, "Bash", input)
	if err != nil || miss != "" {
		t.Fatalf("other task hit = %q %v", miss, err)
	}
}
