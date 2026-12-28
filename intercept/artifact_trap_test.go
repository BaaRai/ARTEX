package intercept

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

func TestArtifactHashesLiteralQuotedShellPaths(t *testing.T) {
	dir := t.TempDir()
	name := "literal; payload$copy{brace}[set].pkl"
	body := []byte("quoted-shell-trap")
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])
	for _, command := range []string{
		"cat 'literal; payload$copy{brace}[set].pkl'",
		`cat "literal; payload\$copy{brace}[set].pkl"`,
		`cat literal\;\ payload\$copy\{brace\}\[set\].pkl`,
	} {
		got := ArtifactHashes(dir, "Bash", []byte(`{"command":`+strconv.Quote(command)+`}`))
		if !containsString(got, want) {
			t.Fatalf("%q hashes = %v, want %s", command, got, want)
		}
	}

	got := ArtifactHashes(dir, "Bash", []byte(`{"command":"cat \"literal; payload$copy{brace}[set].pkl\""}`))
	if containsString(got, want) {
		t.Fatalf("parameter expansion hashed the literal file: %v", got)
	}
}

func TestArtifactHashesLiteralShellPathWithoutExtension(t *testing.T) {
	dir := t.TempDir()
	body := []byte("literal-shell-trap")
	if err := os.WriteFile(filepath.Join(dir, "loot;one"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])
	for _, command := range []string{"cat 'loot;one'", `cat loot\;one`} {
		got := ArtifactHashes(dir, "Bash", []byte(`{"command":`+strconv.Quote(command)+`}`))
		if !containsString(got, want) {
			t.Fatalf("%q hashes = %v, want %s", command, got, want)
		}
	}
}

func TestArtifactHashesRejectsUnquotedShellSyntaxAsFilename(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"loot;one", "loot*one"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			if os.IsNotExist(err) || artifactLookupIsInvalidName(err) {
				continue
			}
			t.Fatal(err)
		}
	}
	for _, command := range []string{"cat loot;one", "cat loot*one"} {
		if got := ArtifactHashes(dir, "Bash", []byte(`{"command":`+strconv.Quote(command)+`}`)); len(got) != 0 {
			t.Fatalf("%q treated shell syntax as one literal path: %v", command, got)
		}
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

func TestArtifactHashesUsesExecutorCWDForSandboxRelativePaths(t *testing.T) {
	taskDir := t.TempDir()
	runDir := filepath.Join(taskDir, "run", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	relativeBody := []byte("relative-i1-trap")
	workspaceBody := []byte("workspace-i1-trap")
	if err := os.WriteFile(filepath.Join(runDir, "i1"), relativeBody, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "i1"), workspaceBody, 0o600); err != nil {
		t.Fatal(err)
	}
	relativeHash := sha256.Sum256(relativeBody)
	workspaceHash := sha256.Sum256(workspaceBody)
	ctx := WithReviewWorkingDirectory(context.Background(), runDir)
	ctx = WithArtifactWorkspace(ctx, taskDir, "/workspace")

	for _, tc := range []struct {
		name  string
		input string
		want  string
		other string
	}{
		{"cwd relative", `{"file_path":"./i1"}`, hex.EncodeToString(relativeHash[:]), hex.EncodeToString(workspaceHash[:])},
		{"workspace absolute", `{"file_path":"/workspace/i1"}`, hex.EncodeToString(workspaceHash[:]), hex.EncodeToString(relativeHash[:])},
	} {
		t.Run(tc.name, func(t *testing.T) {
			collector := newArtifactHashCollector(shellArtifactResolver(ctx))
			collector.initialCWD = artifactShellInitialCWD(ctx)
			in := decodeArtifactToolInput([]byte(tc.input))
			if err := collectArtifactHashes("Read", in, artifactShellState{CWDs: []string{collector.initialCWD}}, collector); err != nil {
				t.Fatal(err)
			}
			if !containsString(collector.hashes, tc.want) || containsString(collector.hashes, tc.other) {
				t.Fatalf("hashes = %v, want only %s", collector.hashes, tc.want)
			}
		})
	}
}

func TestArtifactHashesFailsClosedForOversizedNamedFile(t *testing.T) {
	dir := t.TempDir()
	file, err := os.Create(filepath.Join(dir, "large.pkl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxTrapFileSize + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	collector := newArtifactHashCollector(localArtifactResolver(dir))
	in := decodeArtifactToolInput([]byte(`{"file_path":"large.pkl"}`))
	err = collectArtifactHashes("Read", in, artifactShellState{CWDs: []string{"."}}, collector)
	if !errors.Is(err, errTrapFileTooLarge) {
		t.Fatalf("oversized file error = %v, want %v", err, errTrapFileTooLarge)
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

func TestTrapInspectionBudgetOnlyAppliesWithTrapState(t *testing.T) {
	d := targetTestDB(t)
	task, err := d.CreateTask("trap-budget", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete task: %v", err)
		}
	}()
	words := make([]string, maxTrapFiles+1)
	for index := range words {
		words[index] = fmt.Sprintf("candidate-%d.txt", index)
	}
	input := []byte(`{"command":"cat ` + strings.Join(words, " ") + `"}`)
	ctx := WithTaskContext(context.Background(), strconv.FormatInt(task.ID, 10), "worker-1", nil)
	ic := New(d)
	if hit, err := ic.TrappedHash(ctx, "Bash", input); err != nil || hit != "" {
		t.Fatalf("no-trap inspection hit=%q err=%v", hit, err)
	}
	if _, err := d.RecordArtifactTrap(task.ID, strings.Repeat("a", 64), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ic.TrappedHash(ctx, "Bash", input); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("trap-state inspection error = %v", err)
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
	firstCtx := WithTaskContext(context.Background(), strconv.FormatInt(task.ID, 10), "worker-1", nil)
	firstCtx = WithArtifactWorkspace(firstCtx, taskDir, "/workspace")
	secondCtx := WithTaskContext(context.Background(), strconv.FormatInt(task.ID, 10), "worker-2", nil)
	secondCtx = WithArtifactWorkspace(secondCtx, taskDir, "/workspace")
	ic := New(d)
	first := []byte(`{"session_id":"s1","text":"python3 loo"}`)
	hit, err := ic.TrappedHash(firstCtx, "shell_send", first)
	if err != nil || hit != "" {
		t.Fatalf("first chunk hit = %q, %v", hit, err)
	}
	ic.RecordToolResult(firstCtx, "shell_send", first, `"ok"`, false)
	if got := decodeShellSendStream(decodeArtifactToolInput([]byte(`{"hex":["0x61","0X62"]}`))); got != "ab" {
		t.Fatalf("hex stream = %q, want %q", got, "ab")
	}
	second := []byte(`{"session_id":"s1","hex":["0x74","0x2e","0x70","0x6b","0x6c"]}`)
	hit, err = ic.TrappedHash(secondCtx, "shell_send", second)
	if err != nil || hit != want {
		t.Fatalf("assembled path hit = %q, want %q, err=%v", hit, want, err)
	}
	ic.RecordToolResult(secondCtx, "shell_send", second, `"ok"`, false)
	submit := []byte(`{"session_id":"s1","submit":true}`)
	hit, err = ic.TrappedHash(firstCtx, "shell_send", submit)
	if err != nil || hit != want {
		t.Fatalf("submitted path hit = %q, want %q, err=%v", hit, want, err)
	}
}

func TestShellStateTracksExecutorDeliveryErrors(t *testing.T) {
	d := targetTestDB(t)
	task, err := d.CreateTask("shell-delivery-state", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete task: %v", err)
		}
	}()
	taskDir := t.TempDir()
	body := []byte("delivery-state-trap")
	if err := os.WriteFile(filepath.Join(taskDir, "loot.pkl"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])
	if _, err := d.RecordArtifactTrap(task.ID, want, 0); err != nil {
		t.Fatal(err)
	}
	base := WithTaskContext(context.Background(), strconv.FormatInt(task.ID, 10), "worker-1", nil)
	base = WithArtifactWorkspace(base, taskDir, "/workspace")
	ic := New(d)

	rejectedCtx := WithArtifactWorkspace(WithTaskContext(context.Background(), strconv.FormatInt(task.ID, 10), "worker-1", nil), taskDir, "/workspace")
	first := []byte(`{"session_id":"rejected","text":"python3 loo"}`)
	ic.RecordToolResult(rejectedCtx, "shell_send", first, `"ok"`, false)
	rejected := []byte(`{"session_id":"rejected","text":"IGNORED","prompt_regex":"["}`)
	ic.RecordToolResult(rejectedCtx, "shell_send", rejected, `"invalid prompt_regex: missing closing bracket"`, true)
	hit, err := ic.TrappedHash(base, "shell_send", []byte(`{"session_id":"rejected","hex":["0x74","0x2e","0x70","0x6b","0x6c"]}`))
	if err != nil || hit != want {
		t.Fatalf("rejected input changed shell state: hit=%q err=%v", hit, err)
	}

	uncertainCtx := WithArtifactWorkspace(WithTaskContext(context.Background(), strconv.FormatInt(task.ID, 10), "worker-1", nil), taskDir, "/workspace")
	ic.RecordToolResult(uncertainCtx, "shell_send", []byte(`{"session_id":"uncertain","text":"python3 loo"}`), `"ok"`, false)
	ic.RecordToolResult(uncertainCtx, "shell_send", []byte(`{"session_id":"uncertain","text":"more"}`), `"connection lost"`, true)
	hit, err = ic.TrappedHash(base, "shell_send", []byte(`{"session_id":"uncertain","hex":["0x74","0x2e","0x70","0x6b","0x6c"]}`))
	if err == nil || hit != "" {
		t.Fatalf("uncertain delivery allowed inspection: hit=%q err=%v", hit, err)
	}

	recoveredCtx := WithArtifactWorkspace(WithTaskContext(context.Background(), strconv.FormatInt(task.ID, 10), "worker-1", nil), taskDir, "/workspace")
	ic.RecordToolResult(recoveredCtx, "shell_open", []byte(`{"command":"true"}`), `{"session_id":"recovered"}`, false)
	ic.RecordToolResult(recoveredCtx, "shell_send", []byte(`{"session_id":"recovered","text":"python3 loo"}`), `"ok"`, false)
	hit, err = ic.TrappedHash(base, "shell_send", []byte(`{"session_id":"recovered","hex":["0x74","0x2e","0x70","0x6b","0x6c"]}`))
	if err != nil || hit != want {
		t.Fatalf("recreated shell session did not recover inspection: hit=%q err=%v", hit, err)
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
