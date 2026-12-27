//go:build unix

package server

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"golang.org/x/sys/unix"
)

type exdevMetaSnapshot struct {
	mode os.FileMode
	uid  uint32
	gid  uint32
	atim unix.Timespec
	mtim unix.Timespec
	link string
}

func snapshotUnixMeta(t *testing.T, path string, wantLink string) exdevMetaSnapshot {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatalf("unix.Lstat %s: %v", path, err)
	}
	return exdevMetaSnapshot{
		mode: fi.Mode(),
		uid:  st.Uid,
		gid:  st.Gid,
		atim: st.Atim,
		mtim: st.Mtim,
		link: wantLink,
	}
}

func assertUnixMetaEqual(t *testing.T, label string, got, want exdevMetaSnapshot) {
	t.Helper()
	if got.mode != want.mode {
		t.Errorf("%s mode = %v, want %v", label, got.mode, want.mode)
	}
	if got.uid != want.uid || got.gid != want.gid {
		t.Errorf("%s owner = %d:%d, want %d:%d", label, got.uid, got.gid, want.uid, want.gid)
	}
	if got.atim != want.atim {
		t.Errorf("%s atime = %+v, want %+v", label, got.atim, want.atim)
	}
	if got.mtim != want.mtim {
		t.Errorf("%s mtime = %+v, want %+v", label, got.mtim, want.mtim)
	}
	if got.link != want.link {
		t.Errorf("%s link = %q, want %q", label, got.link, want.link)
	}
}

func injectEXDEVOnTaskMoves(t *testing.T) *int {
	t.Helper()
	var count int
	taskArchiveRenameHook = func(src, dst string, rename func() error) error {
		if strings.Contains(src, string(filepath.Separator)+"tasks"+string(filepath.Separator)) ||
			strings.Contains(dst, string(filepath.Separator)+"tasks"+string(filepath.Separator)) {
			count++
			return &os.LinkError{Op: "rename", Old: src, New: dst, Err: syscall.EXDEV}
		}
		return rename()
	}
	t.Cleanup(func() {
		taskArchiveRenameHook = nil
		taskArchiveCrossMoveHook = nil
	})
	return &count
}

func setUnixTimesNoFollow(t *testing.T, path string, atime, mtime time.Time) {
	t.Helper()
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	aTS, err := unix.TimeToTimespec(atime)
	if err != nil {
		t.Fatal(err)
	}
	mTS, err := unix.TimeToTimespec(mtime)
	if err != nil {
		t.Fatal(err)
	}
	ts := []unix.Timespec{aTS, mTS}
	if err := unix.UtimesNanoAt(int(parent.Fd()), filepath.Base(path), ts, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatalf("utimensat %s: %v", path, err)
	}
}

func TestTaskArchiveEXDEVStageRollbackAndRestorePreservesMetadata(t *testing.T) {
	if runtime.GOOS != "linux" {
		dataDir := t.TempDir()
		taskID := "42"
		srcFile := filepath.Join(dataDir, "tasks", taskID, "main", "evidence.txt")
		if err := os.MkdirAll(filepath.Dir(srcFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(srcFile, []byte("precious"), 0o600); err != nil {
			t.Fatal(err)
		}
		injectEXDEVOnTaskMoves(t)
		if _, err := stageTaskArchiveFiles(dataDir, 1, taskID, 9); err == nil || !strings.Contains(err.Error(), "native ACLs") {
			t.Fatalf("expected unsupported native ACL error on %s, got %v", runtime.GOOS, err)
		}
		if got, err := os.ReadFile(srcFile); err != nil || string(got) != "precious" {
			t.Fatalf("source modified on rejected EXDEV move: got=%q err=%v", got, err)
		}
		return
	}

	dataDir, err := os.MkdirTemp("/tmp", "artex-exdev-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(dataDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
		_ = os.RemoveAll(dataDir)
	})

	exdevCalls := injectEXDEVOnTaskMoves(t)
	taskID := "42"
	explorationID := int64(73)
	taskRoot := filepath.Join(dataDir, "tasks", taskID)
	mainDir := filepath.Join(taskRoot, "main")
	uploadsDir := filepath.Join(taskRoot, "uploads")
	roDir := filepath.Join(taskRoot, "rodir")
	for _, dir := range []string{mainDir, uploadsDir, roDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	roFile := filepath.Join(mainDir, "evidence.txt")
	hardLinkA := filepath.Join(mainDir, "hardlink-a.txt")
	hardLinkB := filepath.Join(mainDir, "hardlink-b.txt")
	roDirFile := filepath.Join(roDir, "locked.txt")
	uploadFile := filepath.Join(uploadsDir, "artifact.bin")
	danglingLink := filepath.Join(mainDir, "dangling")
	relLink := filepath.Join(mainDir, "latest")
	fifoPath := filepath.Join(mainDir, "backpipe")
	fifoLink := filepath.Join(mainDir, "backpipe-link")
	sockPath := filepath.Join(mainDir, "ctl.sock")

	if err := os.WriteFile(roFile, []byte("ro evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hardLinkA, []byte("hard linked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hardLinkA, hardLinkB); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roDirFile, []byte("locked content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(uploadFile, []byte("upload payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../missing-target", danglingLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("evidence.txt", relLink); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if err := os.Link(fifoPath, fifoLink); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("unix socket: %v", err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()

	// If the test user belongs to another group, verify gid ownership is copied too.
	if groups, err := os.Getgroups(); err == nil && len(groups) > 1 {
		egid := os.Getegid()
		for _, g := range groups {
			if g != egid {
				if err := os.Lchown(uploadFile, -1, g); err == nil {
					_ = os.Lchown(danglingLink, -1, g)
					break
				}
			}
		}
	}

	if err := os.Chmod(roFile, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDirFile, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(uploadsDir, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}

	tFileA := time.Unix(1700000100, 123456789)
	tFileM := time.Unix(1700000200, 987654321)
	tLinkA := time.Unix(1700000300, 111222333)
	tLinkM := time.Unix(1700000400, 444555666)
	tDirA := time.Unix(1700000500, 222333444)
	tDirM := time.Unix(1700000600, 777888999)

	setUnixTimesNoFollow(t, roFile, tFileA, tFileM)
	setUnixTimesNoFollow(t, hardLinkA, tFileA, tFileM)
	setUnixTimesNoFollow(t, roDirFile, tFileA, tFileM)
	setUnixTimesNoFollow(t, danglingLink, tLinkA, tLinkM)
	setUnixTimesNoFollow(t, relLink, tLinkA, tLinkM)
	setUnixTimesNoFollow(t, fifoPath, tFileA, tFileM)
	setUnixTimesNoFollow(t, uploadsDir, tDirA, tDirM)
	setUnixTimesNoFollow(t, roDir, tDirA, tDirM)
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatal(err)
	}

	spillDir := agent.TaskSpillDir(dataDir, taskID)
	spillFile := filepath.Join(spillDir, "output-1-1.txt")
	if err := os.MkdirAll(spillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spillFile, []byte("spill"), 0o600); err != nil {
		t.Fatal(err)
	}
	transcriptDir := filepath.Join(dataDir, "transcripts")
	if err := os.MkdirAll(transcriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trA := filepath.Join(transcriptDir, "exp73-a.jsonl")
	trB := filepath.Join(transcriptDir, "exp73-b.jsonl")
	if err := os.WriteFile(trA, []byte("{\"msg\":\"hi\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(trA, trB); err != nil {
		t.Fatal(err)
	}

	trackedRel := []string{
		filepath.Join("main", "evidence.txt"),
		filepath.Join("main", "dangling"),
		filepath.Join("main", "latest"),
		filepath.Join("main", "backpipe"),
		filepath.Join("main", "ctl.sock"),
		filepath.Join("uploads"),
		filepath.Join("uploads", "artifact.bin"),
		filepath.Join("rodir"),
		filepath.Join("rodir", "locked.txt"),
	}
	wantLinks := map[string]string{
		filepath.Join("main", "dangling"): "../missing-target",
		filepath.Join("main", "latest"):   "evidence.txt",
	}
	wantMeta := make(map[string]exdevMetaSnapshot, len(trackedRel))
	for _, rel := range trackedRel {
		wantMeta[rel] = snapshotUnixMeta(t, filepath.Join(taskRoot, rel), wantLinks[rel])
	}

	// Stage across EXDEV.
	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, explorationID)
	if err != nil {
		t.Fatalf("stageTaskArchiveFiles under EXDEV: %v", err)
	}
	if *exdevCalls == 0 {
		t.Fatal("expected EXDEV rename hook to fire during stageTaskArchiveFiles")
	}
	if _, err := os.Lstat(taskRoot); !os.IsNotExist(err) {
		t.Fatalf("source task root still present after stage: %v", err)
	}
	if _, err := os.Lstat(archiveCrossMoveTemp(taskRoot)); !os.IsNotExist(err) {
		t.Fatalf("temporary move directory leaked on source parent: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(stage.root, archiveCrossMoveJournalName)); !os.IsNotExist(err) {
		t.Fatalf("cross-move journal leaked after stage: %v", err)
	}
	stagedTaskRoot := filepath.Join(stage.payload, "files", "tasks", taskID)
	for _, rel := range trackedRel {
		got := snapshotUnixMeta(t, filepath.Join(stagedTaskRoot, rel), wantLinks[rel])
		assertUnixMetaEqual(t, "staged "+rel, got, wantMeta[rel])
	}

	hlAInfo, err := os.Lstat(filepath.Join(stagedTaskRoot, "main", "hardlink-a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	hlBInfo, err := os.Lstat(filepath.Join(stagedTaskRoot, "main", "hardlink-b.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(hlAInfo, hlBInfo) {
		t.Fatal("staged hardlink-a.txt and hardlink-b.txt do not share an inode")
	}
	fifoAInfo, err := os.Lstat(filepath.Join(stagedTaskRoot, "main", "backpipe"))
	if err != nil {
		t.Fatal(err)
	}
	fifoBInfo, err := os.Lstat(filepath.Join(stagedTaskRoot, "main", "backpipe-link"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(fifoAInfo, fifoBInfo) {
		t.Fatal("staged hard-linked FIFOs backpipe and backpipe-link do not share an inode")
	}
	stagedTrAInfo, err := os.Lstat(filepath.Join(stage.payload, "files", "transcripts", "exp73-a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	stagedTrBInfo, err := os.Lstat(filepath.Join(stage.payload, "files", "transcripts", "exp73-b.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(stagedTrAInfo, stagedTrBInfo) {
		t.Fatal("staged hard-linked transcripts exp73-a.jsonl and exp73-b.jsonl lost shared inode across moves")
	}
	wantMTimeTS, err := unix.TimeToTimespec(tFileM)
	if err != nil {
		t.Fatal(err)
	}
	for _, hl := range []string{"hardlink-a.txt", "hardlink-b.txt"} {
		hlPath := filepath.Join(stagedTaskRoot, "main", hl)
		if got, err := os.ReadFile(hlPath); err != nil || string(got) != "hard linked" {
			t.Fatalf("staged %s = %q, %v", hl, got, err)
		}
		got := snapshotUnixMeta(t, hlPath, "")
		if got.mode != 0o600 || got.mtim != wantMTimeTS {
			t.Fatalf("staged %s meta = %+v, want mode 0600 mtime %+v", hl, got, wantMTimeTS)
		}
	}

	// Roll back staging across EXDEV and confirm every attribute returns intact.
	beforeRollbackCalls := *exdevCalls
	if err := stage.rollback(); err != nil {
		t.Fatalf("stage.rollback under EXDEV: %v", err)
	}
	if *exdevCalls == beforeRollbackCalls {
		t.Fatal("expected EXDEV rename hook to fire during stage.rollback")
	}
	if _, err := os.Lstat(stage.root); !os.IsNotExist(err) {
		t.Fatalf("staging root still exists after rollback: %v", err)
	}
	rolledHLA, err := os.Lstat(hardLinkA)
	if err != nil {
		t.Fatal(err)
	}
	rolledHLB, err := os.Lstat(hardLinkB)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(rolledHLA, rolledHLB) {
		t.Fatal("rolled-back hardlink-a.txt and hardlink-b.txt lost shared hard-link identity")
	}
	rolledFifoA, err := os.Lstat(fifoPath)
	if err != nil {
		t.Fatal(err)
	}
	rolledFifoB, err := os.Lstat(fifoLink)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(rolledFifoA, rolledFifoB) {
		t.Fatal("rolled-back hard-linked FIFOs backpipe and backpipe-link lost shared inode")
	}
	rolledTrA, err := os.Lstat(trA)
	if err != nil {
		t.Fatal(err)
	}
	rolledTrB, err := os.Lstat(trB)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(rolledTrA, rolledTrB) {
		t.Fatal("rolled-back hard-linked transcripts lost shared inode across moves")
	}
	for _, rel := range trackedRel {
		if wantLinks[rel] != "" {
			// Readlink after Lstat so symlink atime isn't updated before rollback copies it.
			got := snapshotUnixMeta(t, filepath.Join(taskRoot, rel), "")
			readTarget, err := os.Readlink(filepath.Join(taskRoot, rel))
			if err != nil {
				t.Fatalf("readlink %s: %v", rel, err)
			}
			got.link = readTarget
			assertUnixMetaEqual(t, "rolled-back "+rel, got, wantMeta[rel])
			continue
		}
		got := snapshotUnixMeta(t, filepath.Join(taskRoot, rel), wantLinks[rel])
		assertUnixMetaEqual(t, "rolled-back "+rel, got, wantMeta[rel])
	}

	// Re-stage, pack, commit, extract, install across EXDEV, then rollback install across EXDEV.
	stage, err = stageTaskArchiveFiles(dataDir, 2, taskID, explorationID)
	if err != nil {
		t.Fatalf("second stageTaskArchiveFiles under EXDEV: %v", err)
	}
	archivePath := taskArchivePath(dataDir, 2, taskID)
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42, ExplorationID: explorationID}
	_, _, checksum, err := writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatalf("writeTaskArchivePackage after EXDEV stage: %v", err)
	}
	if err := stage.commit(); err != nil {
		t.Fatal(err)
	}
	extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "2-exdev")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	beforeRestoreCalls := *exdevCalls
	installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 2, ExecPrivilege{})
	if err != nil {
		t.Fatalf("installTaskArchiveFiles under EXDEV: %v", err)
	}
	if *exdevCalls == beforeRestoreCalls {
		t.Fatal("expected EXDEV rename hook to fire during installTaskArchiveFiles")
	}
	if got, err := os.ReadFile(roFile); err != nil || string(got) != "ro evidence" {
		t.Fatalf("restored evidence.txt = %q, %v", got, err)
	}
	beforeRestoreRollbackCalls := *exdevCalls
	if err := installed.rollback(); err != nil {
		t.Fatalf("installed.rollback under EXDEV: %v", err)
	}
	if *exdevCalls == beforeRestoreRollbackCalls {
		t.Fatal("expected EXDEV rename hook to fire during installed.rollback")
	}
	if _, err := os.Lstat(taskRoot); !os.IsNotExist(err) {
		t.Fatalf("taskRoot still present after restore rollback: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(extracted, "files", "tasks", taskID, "main", "evidence.txt")); err != nil {
		t.Fatalf("restore rollback did not return workspace to extracted dir: %v", err)
	}

	// Verify installTaskArchiveFiles and installed.rollback also preserve hard-linked FIFOs
	// and hard-linked transcript moves across EXDEV.
	restoreDataDir := t.TempDir()
	restoreExtracted := filepath.Join(restoreDataDir, "archives", "tasks", ".restore", "3-links")
	restoreMain := filepath.Join(restoreExtracted, "files", "tasks", taskID, "main")
	restoreTranscripts := filepath.Join(restoreExtracted, "files", "transcripts")
	if err := os.MkdirAll(restoreMain, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(restoreTranscripts, 0o700); err != nil {
		t.Fatal(err)
	}
	extFifoA := filepath.Join(restoreMain, "pipe-a")
	extFifoB := filepath.Join(restoreMain, "pipe-b")
	if err := unix.Mkfifo(extFifoA, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(extFifoA, extFifoB); err != nil {
		t.Fatal(err)
	}
	extTrA := filepath.Join(restoreTranscripts, "exp73-a.jsonl")
	extTrB := filepath.Join(restoreTranscripts, "exp73-b.jsonl")
	if err := os.WriteFile(extTrA, []byte("{\"msg\":\"restore\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(extTrA, extTrB); err != nil {
		t.Fatal(err)
	}
	linksInstalled, err := installTaskArchiveFiles(restoreDataDir, restoreExtracted, taskID, 3, ExecPrivilege{})
	if err != nil {
		t.Fatalf("installTaskArchiveFiles hard-linked FIFOs/transcripts: %v", err)
	}
	restFifoA, err := os.Lstat(filepath.Join(restoreDataDir, "tasks", taskID, "main", "pipe-a"))
	if err != nil {
		t.Fatal(err)
	}
	restFifoB, err := os.Lstat(filepath.Join(restoreDataDir, "tasks", taskID, "main", "pipe-b"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(restFifoA, restFifoB) {
		t.Fatal("restored hard-linked FIFOs lost shared inode")
	}
	restTrA, err := os.Lstat(filepath.Join(restoreDataDir, "transcripts", "exp73-a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	restTrB, err := os.Lstat(filepath.Join(restoreDataDir, "transcripts", "exp73-b.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(restTrA, restTrB) {
		t.Fatal("restored hard-linked transcripts lost shared inode across moves")
	}
	if err := linksInstalled.rollback(); err != nil {
		t.Fatalf("linksInstalled.rollback: %v", err)
	}
	rbFifoA, err := os.Lstat(extFifoA)
	if err != nil {
		t.Fatal(err)
	}
	rbFifoB, err := os.Lstat(extFifoB)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(rbFifoA, rbFifoB) {
		t.Fatal("restore-rolled-back hard-linked FIFOs lost shared inode")
	}
	rbTrA, err := os.Lstat(extTrA)
	if err != nil {
		t.Fatal(err)
	}
	rbTrB, err := os.Lstat(extTrB)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(rbTrA, rbTrB) {
		t.Fatal("restore-rolled-back hard-linked transcripts lost shared inode")
	}
}

func newEXDEVStageFixture(t *testing.T, dataDir string, archiveID int64, taskID string) (*taskArchiveFileStage, string) {
	t.Helper()
	srcFile := filepath.Join(dataDir, "tasks", taskID, "main", "evidence.txt")
	if err := os.MkdirAll(filepath.Dir(srcFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcFile, []byte("precious workspace"), 0o600); err != nil {
		t.Fatal(err)
	}
	stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", strconv.FormatInt(archiveID, 10))
	payload := filepath.Join(stageRoot, "payload")
	if err := os.MkdirAll(filepath.Join(payload, "files"), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	journal := archiveStageJournal{
		ArchiveID: archiveID,
		TaskID:    taskID,
		Moves: []archiveFileMove{
			{Source: filepath.Join(dataDir, "tasks", taskID), Relative: filepath.Join("files", "tasks", taskID)},
		},
	}
	if err := writeArchiveJournal(filepath.Join(stageRoot, "journal.json"), journal); err != nil {
		t.Fatal(err)
	}
	stage := &taskArchiveFileStage{dataDir: dataDir, root: stageRoot, payload: payload, journal: journal}
	return stage, srcFile
}

func TestTaskArchiveEXDEVCrashRecovery(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skipf("EXDEV cross-mount copy fallback requires Linux ACL preservation (got %s)", runtime.GOOS)
	}
	errCrash := errors.New("simulated EXDEV crash")

	t.Run("stage_crash_before_rename_keeps_source", func(t *testing.T) {
		dataDir := t.TempDir()
		stage, srcFile := newEXDEVStageFixture(t, dataDir, 10, "42")
		injectEXDEVOnTaskMoves(t)
		taskArchiveCrossMoveHook = func(phase, op, _, _ string) error {
			if phase == "before-rename" && op == "stage" {
				return errCrash
			}
			return nil
		}
		if err := stage.applyMoves(); !errors.Is(err, errCrash) {
			t.Fatalf("expected simulated crash, got %v", err)
		}
		taskArchiveCrossMoveHook = nil
		recovered := &taskArchiveFileStage{root: stage.root, payload: stage.payload, journal: stage.journal}
		if err := recovered.rollback(); err != nil {
			t.Fatalf("recovered.rollback: %v", err)
		}
		if got, err := os.ReadFile(srcFile); err != nil || string(got) != "precious workspace" {
			t.Fatalf("source lost after before-rename recovery: got=%q err=%v", got, err)
		}
		if _, err := os.Lstat(stage.root); !os.IsNotExist(err) {
			t.Fatalf("staging root remains after recovery: %v", err)
		}
	})

	t.Run("stage_crash_before_remove_rolls_back_authoritative_dest", func(t *testing.T) {
		dataDir := t.TempDir()
		stage, srcFile := newEXDEVStageFixture(t, dataDir, 11, "42")
		injectEXDEVOnTaskMoves(t)
		taskArchiveCrossMoveHook = func(phase, op, _, _ string) error {
			if phase == "before-remove" && op == "stage" {
				return errCrash
			}
			return nil
		}
		if err := stage.applyMoves(); !errors.Is(err, errCrash) {
			t.Fatalf("expected simulated crash, got %v", err)
		}
		taskArchiveCrossMoveHook = nil
		// Both source and destination exist; remove source file to prove recovery uses complete dest.
		if err := os.Remove(srcFile); err != nil {
			t.Fatal(err)
		}
		recovered := &taskArchiveFileStage{root: stage.root, payload: stage.payload, journal: stage.journal}
		if err := recovered.rollback(); err != nil {
			t.Fatalf("recovered.rollback: %v", err)
		}
		if got, err := os.ReadFile(srcFile); err != nil || string(got) != "precious workspace" {
			t.Fatalf("source was not restored from authoritative dest: got=%q err=%v", got, err)
		}
		if _, err := os.Lstat(stage.root); !os.IsNotExist(err) {
			t.Fatalf("staging root remains after recovery: %v", err)
		}
	})

	t.Run("stage_replay_finishes_interrupted_source_delete", func(t *testing.T) {
		dataDir := t.TempDir()
		stage, srcFile := newEXDEVStageFixture(t, dataDir, 12, "42")
		injectEXDEVOnTaskMoves(t)
		taskArchiveCrossMoveHook = func(phase, op, _, _ string) error {
			if phase == "before-remove" && op == "stage" {
				return errCrash
			}
			return nil
		}
		if err := stage.applyMoves(); !errors.Is(err, errCrash) {
			t.Fatalf("expected crash on applyMoves, got %v", err)
		}
		taskArchiveCrossMoveHook = nil
		if _, err := os.Stat(srcFile); err != nil {
			t.Fatal(err)
		}
		replayed, err := stageTaskArchiveFiles(dataDir, 12, "42", 73)
		if err != nil {
			t.Fatalf("replay stageTaskArchiveFiles: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dataDir, "tasks", "42")); !os.IsNotExist(err) {
			t.Fatalf("leftover source dir still present after replay: %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(replayed.payload, "files", "tasks", "42", "main", "evidence.txt")); err != nil || string(got) != "precious workspace" {
			t.Fatalf("staged file mismatch after replay: got=%q err=%v", got, err)
		}
	})

	t.Run("stage_rollback_crash_before_remove_cleans_staged_copy", func(t *testing.T) {
		dataDir := t.TempDir()
		stage, srcFile := newEXDEVStageFixture(t, dataDir, 13, "42")
		injectEXDEVOnTaskMoves(t)
		if err := stage.applyMoves(); err != nil {
			t.Fatal(err)
		}
		taskArchiveCrossMoveHook = func(phase, op, _, _ string) error {
			if phase == "before-remove" && op == "stage-rollback" {
				return errCrash
			}
			return nil
		}
		if err := stage.rollbackFiles(); !errors.Is(err, errCrash) {
			t.Fatalf("expected simulated crash on rollback, got %v", err)
		}
		taskArchiveCrossMoveHook = nil
		// Both staged and restored source exist with cross-move.json pending.
		if err := stage.rollbackFiles(); err != nil {
			t.Fatalf("retry rollbackFiles: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(stage.payload, "files", "tasks", "42")); !os.IsNotExist(err) {
			t.Fatalf("staged source remains after stage-rollback recovery: %v", err)
		}
		if got, err := os.ReadFile(srcFile); err != nil || string(got) != "precious workspace" {
			t.Fatalf("restored source mismatch: got=%q err=%v", got, err)
		}
	})

	t.Run("rollback_without_cross_move_journal_still_errors_on_conflict", func(t *testing.T) {
		dataDir := t.TempDir()
		stage, srcFile := newEXDEVStageFixture(t, dataDir, 14, "42")
		injectEXDEVOnTaskMoves(t)
		if err := stage.applyMoves(); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(srcFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := stage.rollbackFiles(); err == nil || !strings.Contains(err.Error(), "archive rollback destination exists") {
			t.Fatalf("expected conflict error without cross-move.json, got %v", err)
		}
	})

	t.Run("restore_crash_recovery_before_rename_and_before_remove", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			phase string
		}{
			{name: "before_rename", phase: "before-rename"},
			{name: "before_remove", phase: "before-remove"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dataDir := t.TempDir()
				extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "21-crash")
				src := filepath.Join(extracted, "files", "tasks", "42")
				dst := filepath.Join(dataDir, "tasks", "42")
				if err := os.MkdirAll(filepath.Join(src, "main"), 0o700); err != nil {
					t.Fatal(err)
				}
				srcFile := filepath.Join(src, "main", "evidence.txt")
				if err := os.WriteFile(srcFile, []byte("restored payload"), 0o600); err != nil {
					t.Fatal(err)
				}
				moves := []restoredArchivePath{{Source: src, Destination: dst}}
				if err := writeArchiveJournal(filepath.Join(extracted, "restore-journal.json"), archiveRestoreJournal{
					ArchiveID: 21, TaskID: 42, Moves: moves,
				}); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
					t.Fatal(err)
				}
				injectEXDEVOnTaskMoves(t)
				taskArchiveCrossMoveHook = func(phase, op, _, _ string) error {
					if phase == tc.phase && op == "restore" {
						return errCrash
					}
					return nil
				}
				if err := moveArchiveBetweenDirs(extracted, "restore", src, dst, nil, ""); !errors.Is(err, errCrash) {
					t.Fatalf("expected crash, got %v", err)
				}
				taskArchiveCrossMoveHook = nil
				if tc.phase == "before-remove" {
					// Simulate partial deletion of extracted source while destination is complete.
					if err := os.Remove(srcFile); err != nil {
						t.Fatal(err)
					}
				}
				recovered := &taskArchiveRestoreFiles{extracted: extracted, moves: moves}
				if err := recovered.rollback(); err != nil {
					t.Fatalf("recovered.rollback: %v", err)
				}
				if _, err := os.Lstat(dst); !os.IsNotExist(err) {
					t.Fatalf("destination remains after restore rollback: %v", err)
				}
				if _, err := os.Lstat(archiveCrossMoveTemp(dst)); !os.IsNotExist(err) {
					t.Fatalf("temp copy remains on destination parent: %v", err)
				}
				if got, err := os.ReadFile(srcFile); err != nil || string(got) != "restored payload" {
					t.Fatalf("extracted workspace file=%q err=%v", got, err)
				}
			})
		}
	})

	t.Run("restore_rollback_crash_before_remove_and_cleanup_temp", func(t *testing.T) {
		dataDir := t.TempDir()
		extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "22-crash")
		src := filepath.Join(extracted, "files", "tasks", "42")
		dst := filepath.Join(dataDir, "tasks", "42")
		if err := os.MkdirAll(filepath.Join(dst, "main"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, "main", "evidence.txt"), []byte("rolled back"), 0o600); err != nil {
			t.Fatal(err)
		}
		moves := []restoredArchivePath{{Source: src, Destination: dst}}
		if err := os.MkdirAll(filepath.Dir(src), archiveDirMode); err != nil {
			t.Fatal(err)
		}
		injectEXDEVOnTaskMoves(t)
		taskArchiveCrossMoveHook = func(phase, op, _, _ string) error {
			if phase == "before-remove" && op == "restore-rollback" {
				return errCrash
			}
			return nil
		}
		if err := moveArchiveBetweenDirs(extracted, "restore-rollback", dst, src, nil, ""); !errors.Is(err, errCrash) {
			t.Fatalf("expected crash on restore-rollback, got %v", err)
		}
		taskArchiveCrossMoveHook = nil
		recovered := &taskArchiveRestoreFiles{extracted: extracted, moves: moves}
		if err := recovered.rollback(); err != nil {
			t.Fatalf("recovered.rollback: %v", err)
		}
		if _, err := os.Lstat(dst); !os.IsNotExist(err) {
			t.Fatalf("leftover dst remains after restore-rollback recovery: %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(src, "main", "evidence.txt")); err != nil || string(got) != "rolled back" {
			t.Fatalf("extracted evidence = %q, %v", got, err)
		}

		// Also verify cleanupRestoredCrossMoveTemp removes an orphaned restore temp copy.
		orphanTmp := archiveCrossMoveTemp(dst)
		if err := os.MkdirAll(orphanTmp, 0o700); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(archiveCrossMoveRecord{
			State: archiveCrossMovePreparing, Op: "restore", Source: src, Destination: dst, Temp: orphanTmp,
		})
		if err := os.WriteFile(filepath.Join(extracted, archiveCrossMoveJournalName), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := cleanupRestoredCrossMoveTemp(extracted, moves); err != nil {
			t.Fatalf("cleanupRestoredCrossMoveTemp: %v", err)
		}
		if _, err := os.Lstat(orphanTmp); !os.IsNotExist(err) {
			t.Fatalf("orphan temp dir still present: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(extracted, archiveCrossMoveJournalName)); !os.IsNotExist(err) {
			t.Fatalf("cross-move journal still present: %v", err)
		}
	})

	t.Run("temp_cleanup_failure_retains_cross_move_journal", func(t *testing.T) {
		dataDir := t.TempDir()
		controlDir := filepath.Join(dataDir, "control")
		if err := os.MkdirAll(controlDir, 0o700); err != nil {
			t.Fatal(err)
		}
		dstDir := filepath.Join(dataDir, "dst")
		tmpBase := archiveCrossMoveTempBase("42")
		if err := os.MkdirAll(filepath.Join(dstDir, tmpBase), 0o700); err != nil {
			t.Fatal(err)
		}
		probe := filepath.Join(dstDir, "probe")
		if err := os.WriteFile(probe, []byte("p"), 0o600); err != nil {
			t.Fatal(err)
		}
		journalPath := filepath.Join(controlDir, archiveCrossMoveJournalName)
		if err := os.WriteFile(journalPath, []byte(`{"op":"restore"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dstDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dstDir, 0o700) })
		if err := os.Remove(probe); err == nil {
			t.Skip("process bypasses directory write permissions (e.g., CAP_DAC_OVERRIDE)")
		}

		dstRoot, err := os.OpenRoot(dstDir)
		if err != nil {
			t.Fatal(err)
		}
		defer dstRoot.Close()

		cause := errors.New("copy failed")
		gotErr := cleanupFailedCrossMoveTemp(dstRoot, tmpBase, journalPath, controlDir, cause)
		if !errors.Is(gotErr, cause) || !errors.Is(gotErr, os.ErrPermission) {
			t.Fatalf("expected joined cause and permission error, got %v", gotErr)
		}
		if _, err := os.Lstat(journalPath); err != nil {
			t.Fatalf("cross-move journal was deleted despite temp cleanup failure: %v", err)
		}

		// Once destination parent is writable again, cleanup succeeds and removes the journal.
		if err := os.Chmod(dstDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if gotErr := cleanupFailedCrossMoveTemp(dstRoot, tmpBase, journalPath, controlDir, cause); !errors.Is(gotErr, cause) {
			t.Fatalf("expected cause error after writable cleanup, got %v", gotErr)
		}
		if _, err := os.Lstat(journalPath); !os.IsNotExist(err) {
			t.Fatalf("cross-move journal remained after temp cleanup succeeded: %v", err)
		}
	})

	t.Run("multi_move_rollback_preserves_pending_cross_move_journal", func(t *testing.T) {
		for _, kind := range []string{"stage-rollback", "restore-rollback"} {
			t.Run(kind, func(t *testing.T) {
				dataDir := t.TempDir()
				taskID := "42"
				taskFile := filepath.Join(dataDir, "tasks", taskID, "main", "workspace.txt")
				spillFile := filepath.Join(agent.TaskSpillDir(dataDir, taskID), "output-1-1.txt")
				for path, body := range map[string]string{
					taskFile:  "workspace body",
					spillFile: "spill body",
				} {
					if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
				}

				// Treat both /tasks/ and /spill/ as cross-mount paths so backward rollback sees spill first, then tasks.
				taskArchiveRenameHook = func(src, dst string, rename func() error) error {
					if strings.Contains(src, "tasks") || strings.Contains(dst, "tasks") || strings.Contains(src, "spill") || strings.Contains(dst, "spill") {
						return &os.LinkError{Op: "rename", Old: src, New: dst, Err: syscall.EXDEV}
					}
					return rename()
				}
				t.Cleanup(func() {
					taskArchiveRenameHook = nil
					taskArchiveCrossMoveHook = nil
				})

				if kind == "stage-rollback" {
					stage, err := stageTaskArchiveFiles(dataDir, 31, taskID, 73)
					if err != nil {
						t.Fatal(err)
					}
					taskArchiveCrossMoveHook = func(phase, op, src, _ string) error {
						if phase == "before-remove" && op == "stage-rollback" && strings.Contains(src, "spill") {
							return errCrash
						}
						return nil
					}
					if err := stage.rollbackFiles(); !errors.Is(err, errCrash) {
						t.Fatalf("expected spill rollback crash, got %v", err)
					}
					taskArchiveCrossMoveHook = nil

					rec, ok, err := readCrossMoveRecord(filepath.Join(stage.root, archiveCrossMoveJournalName))
					if err != nil || !ok || !strings.Contains(rec.Source, "spill") {
						t.Fatalf("pending spill cross-move journal lost or overwritten: rec=%+v ok=%v err=%v", rec, ok, err)
					}
					if err := stage.rollback(); err != nil {
						t.Fatalf("retry stage.rollback: %v", err)
					}
					for path, want := range map[string]string{taskFile: "workspace body", spillFile: "spill body"} {
						if got, err := os.ReadFile(path); err != nil || string(got) != want {
							t.Fatalf("restored %s = %q, %v", path, got, err)
						}
					}
					return
				}

				stage, err := stageTaskArchiveFiles(dataDir, 32, taskID, 73)
				if err != nil {
					t.Fatal(err)
				}
				archivePath := taskArchivePath(dataDir, 32, taskID)
				snap := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42, ExplorationID: 73}
				_, _, checksum, err := writeTaskArchivePackage(archivePath, stage.payload, snap)
				if err != nil {
					t.Fatal(err)
				}
				if err := stage.commit(); err != nil {
					t.Fatal(err)
				}
				extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "32-multi")
				if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
					t.Fatal(err)
				}
				installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 32, ExecPrivilege{})
				if err != nil {
					t.Fatal(err)
				}
				taskArchiveCrossMoveHook = func(phase, op, src, _ string) error {
					if phase == "before-remove" && op == "restore-rollback" && strings.Contains(src, "spill") {
						return errCrash
					}
					return nil
				}
				if err := installed.rollback(); !errors.Is(err, errCrash) {
					t.Fatalf("expected spill restore-rollback crash, got %v", err)
				}
				taskArchiveCrossMoveHook = nil

				rec, ok, err := readCrossMoveRecord(filepath.Join(extracted, archiveCrossMoveJournalName))
				if err != nil || !ok || !strings.Contains(rec.Source, "spill") {
					t.Fatalf("pending spill restore cross-move journal lost or overwritten: rec=%+v ok=%v err=%v", rec, ok, err)
				}
				recovered := &taskArchiveRestoreFiles{extracted: extracted, moves: installed.moves}
				if err := recovered.rollback(); err != nil {
					t.Fatalf("retry restore rollback: %v", err)
				}
				for _, hot := range []string{taskFile, spillFile} {
					if _, err := os.Lstat(hot); !os.IsNotExist(err) {
						t.Fatalf("hot path %s still exists after restore rollback: %v", hot, err)
					}
				}
				if _, err := os.Lstat(filepath.Join(extracted, "files", "tasks", taskID, "main", "workspace.txt")); err != nil {
					t.Fatalf("workspace missing from extracted dir: %v", err)
				}
				if _, err := os.Lstat(filepath.Join(extracted, "files", "spill", "tasks", taskID, "output-1-1.txt")); err != nil {
					t.Fatalf("spill missing from extracted dir: %v", err)
				}
			})
		}
	})

	t.Run("long_transcript_name_exdev_stage_and_rollback", func(t *testing.T) {
		dataDir := t.TempDir()
		name := "exp73-" + strings.Repeat("a", 243) + ".jsonl"
		if len(name) != 255 {
			t.Fatalf("len(name) = %d, want 255", len(name))
		}
		transcript := filepath.Join(dataDir, "transcripts", name)
		if err := os.MkdirAll(filepath.Dir(transcript), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(transcript, []byte("{\"ok\":true}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		taskArchiveRenameHook = func(src, dst string, rename func() error) error {
			return &os.LinkError{Op: "rename", Old: src, New: dst, Err: syscall.EXDEV}
		}
		t.Cleanup(func() { taskArchiveRenameHook = nil })

		stage, err := stageTaskArchiveFiles(dataDir, 41, "42", 73)
		if err != nil {
			t.Fatalf("stageTaskArchiveFiles with 255-byte transcript under EXDEV: %v", err)
		}
		staged := filepath.Join(stage.payload, "files", "transcripts", name)
		if got, err := os.ReadFile(staged); err != nil || string(got) != "{\"ok\":true}\n" {
			t.Fatalf("staged long transcript = %q, %v", got, err)
		}
		if err := stage.rollback(); err != nil {
			t.Fatalf("rollback long transcript: %v", err)
		}
		if got, err := os.ReadFile(transcript); err != nil || string(got) != "{\"ok\":true}\n" {
			t.Fatalf("rolled-back long transcript = %q, %v", got, err)
		}
	})

	t.Run("long_destination_socket_path_exdev", func(t *testing.T) {
		base, err := os.MkdirTemp("/tmp", "ax")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(base) })
		dataDir := filepath.Join(base, strings.Repeat("d", 36))
		sockDir := filepath.Join(dataDir, "tasks", "42", "main")
		if err := os.MkdirAll(sockDir, 0o700); err != nil {
			t.Fatal(err)
		}
		sockPath := filepath.Join(sockDir, "ctl.sock")
		if len(sockPath) >= 100 {
			t.Fatalf("fixture source socket path unexpectedly long (%d bytes)", len(sockPath))
		}
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Skipf("unix socket: %v", err)
		}
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = ln.Close()

		injectEXDEVOnTaskMoves(t)
		stage, err := stageTaskArchiveFiles(dataDir, 42, "42", 73)
		if err != nil {
			t.Fatalf("stageTaskArchiveFiles with >104-byte socket destination under EXDEV: %v", err)
		}
		stagedSock := filepath.Join(stage.payload, "files", "tasks", "42", "main", "ctl.sock")
		if len(stagedSock) <= 104 {
			t.Fatalf("expected staged socket path > 104 bytes, got %d (%s)", len(stagedSock), stagedSock)
		}
		fi, err := os.Lstat(stagedSock)
		if err != nil || fi.Mode()&os.ModeSocket == 0 {
			t.Fatalf("staged socket missing or wrong mode: fi=%v err=%v", fi, err)
		}
		if err := stage.rollback(); err != nil {
			t.Fatalf("rollback socket under EXDEV: %v", err)
		}
		fi, err = os.Lstat(sockPath)
		if err != nil || fi.Mode()&os.ModeSocket == 0 {
			t.Fatalf("rolled-back socket missing or wrong mode: fi=%v err=%v", fi, err)
		}
	})

	t.Run("incomplete_cross_move_without_committing_state_never_deletes_source", func(t *testing.T) {
		dataDir := t.TempDir()
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "90")
		payload := filepath.Join(stageRoot, "payload")
		stagedFile := filepath.Join(payload, "files", "tasks", "42", "main", "evidence.txt")
		if err := os.MkdirAll(filepath.Dir(stagedFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stagedFile, []byte("precious staged"), 0o600); err != nil {
			t.Fatal(err)
		}
		unrelatedLive := filepath.Join(dataDir, "tasks", "42", "main", "new-run.txt")
		if err := os.MkdirAll(filepath.Dir(unrelatedLive), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unrelatedLive, []byte("unrelated live"), 0o600); err != nil {
			t.Fatal(err)
		}
		srcRel := filepath.Join("archives", "tasks", ".staging", "90", "payload", "files", "tasks", "42")
		dstRel := filepath.Join("tasks", "42")
		if err := writeArchiveJournal(filepath.Join(stageRoot, archiveCrossMoveJournalName), archiveCrossMoveRecord{
			State:       archiveCrossMovePreparing,
			Op:          "stage-rollback",
			Source:      srcRel,
			Destination: dstRel,
			Temp:        archiveCrossMoveTemp(dstRel),
		}); err != nil {
			t.Fatal(err)
		}
		stage := &taskArchiveFileStage{
			dataDir: dataDir,
			root:    stageRoot,
			payload: payload,
			journal: archiveStageJournal{
				ArchiveID: 90,
				TaskID:    "42",
				Moves:     []archiveFileMove{{Source: filepath.Join(dataDir, "tasks", "42"), Relative: filepath.Join("files", "tasks", "42")}},
			},
		}
		err := stage.rollbackFiles()
		if err == nil || !strings.Contains(err.Error(), "uncommitted cross-mount move") {
			t.Fatalf("expected uncommitted destination conflict error, got %v", err)
		}
		if got, readErr := os.ReadFile(stagedFile); readErr != nil || string(got) != "precious staged" {
			t.Fatalf("staged payload was modified or deleted: got=%q err=%v", got, readErr)
		}
		if got, readErr := os.ReadFile(unrelatedLive); readErr != nil || string(got) != "unrelated live" {
			t.Fatalf("live directory was modified or deleted: got=%q err=%v", got, readErr)
		}
	})

	t.Run("chown_eperm_returns_error_when_ownership_differs", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("requires non-root process to trigger EPERM on mismatched UID")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "owned.txt")
		if err := os.WriteFile(path, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()

		otherUID := 0
		if err := chownFile(f, archiveEntryMeta{uid: otherUID, gid: os.Getegid()}); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("chownFile with mismatched uid = %v, want permission error", err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		if err := chownRootEntry(root, "owned.txt", archiveEntryMeta{uid: otherUID, gid: os.Getegid()}); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("chownRootEntry with mismatched uid = %v, want permission error", err)
		}
		if err := chownFile(f, archiveEntryMeta{uid: os.Geteuid(), gid: os.Getegid()}); err != nil {
			t.Fatalf("chownFile with matching ownership = %v", err)
		}
		if err := chownRootEntry(root, "owned.txt", archiveEntryMeta{uid: os.Geteuid(), gid: os.Getegid()}); err != nil {
			t.Fatalf("chownRootEntry with matching ownership = %v", err)
		}
	})

	t.Run("tampered_cross_move_journal_rejected", func(t *testing.T) {
		dataDir := t.TempDir()
		outsideDir := t.TempDir()
		victim := filepath.Join(outsideDir, "victim.txt")
		if err := os.WriteFile(victim, []byte("DO_NOT_DELETE"), 0o600); err != nil {
			t.Fatal(err)
		}
		escapedSource, err := filepath.Rel(dataDir, victim)
		if err != nil {
			t.Fatal(err)
		}
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "91")
		payload := filepath.Join(stageRoot, "payload")
		if err := os.MkdirAll(filepath.Join(payload, "files", "tasks", "7"), 0o700); err != nil {
			t.Fatal(err)
		}
		bogus := archiveCrossMoveRecord{
			State:       archiveCrossMovePreparing,
			Op:          "stage",
			Source:      escapedSource,
			Destination: filepath.Join("files", "tasks", "7"),
			Temp:        archiveCrossMoveTemp(filepath.Join("files", "tasks", "7")),
		}
		raw, _ := json.Marshal(bogus)
		if err := os.WriteFile(filepath.Join(stageRoot, archiveCrossMoveJournalName), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		stage := &taskArchiveFileStage{
			dataDir: dataDir,
			root:    stageRoot,
			payload: payload,
			journal: archiveStageJournal{
				ArchiveID: 91,
				TaskID:    "7",
				Moves:     []archiveFileMove{{Source: filepath.Join(dataDir, "tasks", "7"), Relative: filepath.Join("files", "tasks", "7")}},
			},
		}
		if err := stage.rollbackFiles(); err == nil {
			t.Fatal("rollbackFiles accepted tampered cross-move.json")
		}
		if got, err := os.ReadFile(victim); err != nil || string(got) != "DO_NOT_DELETE" {
			t.Fatalf("victim outside dataDir modified or removed despite tampered cross-move.json: got=%q err=%v", got, err)
		}
	})

	t.Run("symlink_escape_refused_even_under_exdev", func(t *testing.T) {
		dataDir := t.TempDir()
		outsideDir := t.TempDir()
		victimDir := filepath.Join(outsideDir, "tasks", "7")
		mustWriteFile(t, filepath.Join(victimDir, "victim.txt"), "KEEP_OUTSIDE")
		mustSymlink(t, filepath.Join(outsideDir, "tasks"), filepath.Join(dataDir, "tasks"))
		injectEXDEVOnTaskMoves(t)
		stage := newRootStageFixture(t, dataDir, 92, "7")
		if err := stage.applyMoves(); err == nil {
			t.Fatal("applyMoves escaped dataDir under EXDEV")
		}
		if _, err := os.Stat(filepath.Join(victimDir, "victim.txt")); err != nil {
			t.Fatalf("outside victim missing: %v", err)
		}
	})

	if os.Getenv("ARTEX_PG_DSN") != "" {
		t.Run("pg_startup_recovery_after_exdev_before_remove", func(t *testing.T) {
			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			task, err := m.CreateTask("pg exdev recovery", "keep workspace", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := strconv.ParseInt(task.ID, 10, 64)
			defer func() {
				_, _ = m.pg.Exec("DELETE FROM task_archives WHERE task_id=$1", id)
				_ = m.pg.DeleteTask(id)
			}()
			if err := m.pg.SetPaused(id, true); err != nil {
				t.Fatal(err)
			}
			job, err := m.pg.QueueTaskArchive(id)
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := m.pg.SnapshotTaskArchive(id)
			if err != nil {
				t.Fatal(err)
			}
			stage, srcFile := newEXDEVStageFixture(t, m.dir, job.ID, task.ID)
			_ = snapshot
			injectEXDEVOnTaskMoves(t)
			taskArchiveCrossMoveHook = func(phase, op, _, _ string) error {
				if phase == "before-remove" && op == "stage" {
					return errCrash
				}
				return nil
			}
			if err := stage.applyMoves(); !errors.Is(err, errCrash) {
				t.Fatalf("expected crash, got %v", err)
			}
			taskArchiveCrossMoveHook = nil
			if err := recoverTaskArchiveStages(m.dir, m.pg); err != nil {
				t.Fatalf("recoverTaskArchiveStages: %v", err)
			}
			if got, err := os.ReadFile(srcFile); err != nil || string(got) != "precious workspace" {
				t.Fatalf("source lost after PG recovery: got=%q err=%v", got, err)
			}
		})
	}
}
