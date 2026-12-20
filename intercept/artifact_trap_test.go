package intercept

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

func TestArtifactHashesFollowsCDAndDecodesFileFields(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("nested-trap")
	if err := os.WriteFile(filepath.Join(dir, "subdir", "loot.py"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])
	got := ArtifactHashes(dir, "Bash", []byte(`{"command":"cd subdir && python3 loot.py"}`))
	if !containsString(got, want) {
		t.Fatalf("cd-relative hashes = %v, want %s", got, want)
	}
	got = ArtifactHashes(dir, "Read", []byte(`{"file_path":"subdir/loot.py"}`))
	if !containsString(got, want) {
		t.Fatalf("file_path hashes = %v, want %s", got, want)
	}
}

func TestArtifactHashesMapsSandboxWorkspace(t *testing.T) {
	taskDir := t.TempDir()
	runDir := filepath.Join(taskDir, "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("sandbox-trap")
	if err := os.WriteFile(filepath.Join(taskDir, "loot.pkl"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])
	ctx := WithReviewWorkingDirectory(context.Background(), runDir)
	ctx = WithArtifactWorkspace(ctx, taskDir, "/workspace")
	collector := newArtifactHashCollector(shellArtifactResolver(ctx))
	for _, command := range []string{"cat loot.pkl", "cat /workspace/loot.pkl"} {
		collector.hashes = nil
		collector.seenHash = map[string]bool{}
		collector.seenPaths = map[string]bool{}
		collector.paths = 0
		if _, err := analyzeShellCommand(command, []string{"."}, collector.resolver, collector); err != nil {
			t.Fatal(err)
		}
		if !containsString(collector.hashes, want) {
			t.Fatalf("%q hashes = %v, want %s", command, collector.hashes, want)
		}
	}
}

func TestArtifactHashesRejectsSymlinkedAncestor(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	body := []byte("outside-trap")
	if err := os.WriteFile(filepath.Join(outside, "loot.pkl"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	sum := sha256.Sum256(body)
	got := ArtifactHashes(root, "Bash", []byte(`{"command":"cat linked/loot.pkl"}`))
	if containsString(got, hex.EncodeToString(sum[:])) {
		t.Fatalf("hash followed a symlinked ancestor: %v", got)
	}
}

func TestArtifactHashesDoesNotTruncateSHAOrPaths(t *testing.T) {
	hashes := make([]string, 0, 10)
	for index := 0; index < 9; index++ {
		hashes = append(hashes, fmt.Sprintf("%064x", index+1))
	}
	input := []byte(`{"command":"echo ` + strings.Join(hashes, " ") + `"}`)
	got := ArtifactHashes("", "Bash", input)
	if !containsString(got, hashes[8]) {
		t.Fatalf("last SHA was truncated: %v", got)
	}
	words := make([]string, maxTrapFiles+1)
	for index := range words {
		words[index] = fmt.Sprintf("candidate-%d", index)
	}
	collector := newArtifactHashCollector(localArtifactResolver(t.TempDir()))
	_, err := analyzeShellCommand(strings.Join(words, " "), []string{"."}, collector.resolver, collector)
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("oversized candidate set error = %v", err)
	}
}

func TestGenericShellWordsPropagatePathBudgetError(t *testing.T) {
	words := make([]string, maxTrapFiles+2)
	for index := range words {
		words[index] = fmt.Sprintf("candidate-%d", index)
	}
	command := "case x in " + strings.Join(words, "|") + ") echo ok;; esac"
	collector := newArtifactHashCollector(localArtifactResolver(t.TempDir()))
	_, err := analyzeShellCommand(command, []string{"."}, collector.resolver, collector)
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("oversized candidate set in case clause error = %v", err)
	}
}

func TestDecodeShellSendStreamMatchesExecutorHexPrefixes(t *testing.T) {
	got := decodeShellSendStream(decodeArtifactToolInput([]byte(`{"hex":["0x61","0X62","0x0X63"]}`)))
	if got != "abc" {
		t.Fatalf("hex stream = %q, want %q", got, "abc")
	}
}

func TestTrappedHashSeesInputSplitAcrossShellSend(t *testing.T) {
	d := targetTestDB(t)
	task, err := d.CreateTask("shell-send-trap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete task: %v", err)
		}
	}()
	taskDir := t.TempDir()
	body := []byte("split-shell-trap")
	if err := os.WriteFile(filepath.Join(taskDir, "loot.pkl"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])
	if _, err := d.RecordArtifactTrap(task.ID, want, 0); err != nil {
		t.Fatal(err)
	}
	ctx := WithTaskContext(context.Background(), strconv.FormatInt(task.ID, 10), "worker-1", nil)
	ctx = WithArtifactWorkspace(ctx, taskDir, "/workspace")
	ic := New(d)
	first := []byte(`{"session_id":"s1","text":"python3 loo"}`)
	hit, err := ic.TrappedHash(ctx, "shell_send", first)
	if err != nil || hit != "" {
		t.Fatalf("first chunk hit = %q, %v", hit, err)
	}
	ic.RecordAllowedToolCall(ctx, "shell_send", first)
	if got := decodeShellSendStream(decodeArtifactToolInput([]byte(`{"hex":["0x61","0X62"]}`))); got != "ab" {
		t.Fatalf("hex stream = %q, want %q", got, "ab")
	}
	second := []byte(`{"session_id":"s1","hex":["0x74","0x2e","0x70","0x6b","0x6c"]}`)
	hit, err = ic.TrappedHash(ctx, "shell_send", second)
	if err != nil || hit != want {
		t.Fatalf("assembled path hit = %q, want %q, err=%v", hit, want, err)
	}
	ic.RecordAllowedToolCall(ctx, "shell_send", second)
	submit := []byte(`{"session_id":"s1","submit":true}`)
	hit, err = ic.TrappedHash(ctx, "shell_send", submit)
	if err != nil || hit != want {
		t.Fatalf("submitted path hit = %q, want %q, err=%v", hit, want, err)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
