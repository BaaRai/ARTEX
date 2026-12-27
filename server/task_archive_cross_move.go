package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/traffic"
)

type archiveFileID struct {
	dev uint64
	ino uint64
}

type archiveMovePlanTracker struct {
	root  *os.Root
	links map[archiveFileID]string
}

func newArchiveMovePlanTracker(root *os.Root) *archiveMovePlanTracker {
	if root == nil {
		return nil
	}
	return &archiveMovePlanTracker{
		root:  root,
		links: map[archiveFileID]string{},
	}
}

type archiveCopyState struct {
	buf              []byte
	dstTree          *os.Root
	links            map[archiveFileID]string
	plan             *archiveMovePlanTracker
	tmpBase          string
	planTmpDirRel    string
	planDstRel       string
	pendingPlanLinks map[archiveFileID]string
}

func (s *archiveCopyState) tryLinkExisting(meta archiveEntryMeta, treeRel string) (bool, error) {
	id, hasID := meta.fileID()
	if !hasID {
		return false, nil
	}
	if existingRel, ok := s.links[id]; ok {
		return true, s.dstTree.Link(existingRel, treeRel)
	}
	if s.plan != nil && s.plan.root != nil && s.planDstRel != "" {
		if existingPlanRel, ok := s.plan.links[id]; ok {
			tmpPlanRel := treeRel
			if s.planTmpDirRel != "" && s.planTmpDirRel != "." {
				tmpPlanRel = filepath.Join(s.planTmpDirRel, treeRel)
			}
			err := s.plan.root.Link(existingPlanRel, tmpPlanRel)
			if err == nil {
				return true, nil
			}
			if errors.Is(err, syscall.EXDEV) {
				return false, nil
			}
			return false, err
		}
	}
	return false, nil
}

func (s *archiveCopyState) recordCopiedEntry(meta archiveEntryMeta, treeRel string) {
	id, ok := meta.hardLinkKey()
	if !ok {
		return
	}
	s.links[id] = treeRel
	if s.pendingPlanLinks != nil && s.planDstRel != "" {
		if suffix, trimmed := strings.CutPrefix(treeRel, s.tmpBase); trimmed {
			s.pendingPlanLinks[id] = filepath.Join(s.planDstRel, suffix)
		}
	}
}

const (
	archiveCrossMovePreparing  = "preparing"
	archiveCrossMoveCommitting = "committing"
)

type archiveCrossMoveRecord struct {
	State       string `json:"state"`
	Op          string `json:"op"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Temp        string `json:"temp"`
}

type archiveCrossMoveReq struct {
	controlDir string
	op         string
	srcRoot    *os.Root
	srcRel     string
	dstRoot    *os.Root
	dstRel     string
	recordSrc  string
	recordDst  string
	srcDisplay string
	dstDisplay string
	plan       *archiveMovePlanTracker
	dstPlanRel string
}

func invokeArchiveRename(src, dst string, rename func() error) error {
	if taskArchiveRenameHook != nil {
		return taskArchiveRenameHook(src, dst, rename)
	}
	return rename()
}

func archiveCrossMoveTempBase(dstBase string) string {
	sum := sha256.Sum256([]byte(dstBase))
	return ".exdev-tmp-" + hex.EncodeToString(sum[:8])
}

func archiveCrossMoveTemp(dstPath string) string {
	clean := filepath.Clean(dstPath)
	dir := filepath.Dir(clean)
	name := archiveCrossMoveTempBase(filepath.Base(clean))
	if dir == "." {
		return name
	}
	return filepath.Join(dir, name)
}

func preserveEntryMode(mode fs.FileMode) fs.FileMode {
	return mode & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
}

func moveArchiveBetweenDirs(controlDir, op, src, dst string, plan *archiveMovePlanTracker, dstPlanRel string) error {
	srcParent, err := os.OpenRoot(filepath.Dir(src))
	if err != nil {
		return err
	}
	defer srcParent.Close()
	dstParent, err := os.OpenRoot(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer dstParent.Close()
	return moveArchivePath(archiveCrossMoveReq{
		controlDir: controlDir,
		op:         op,
		srcRoot:    srcParent,
		srcRel:     filepath.Base(src),
		dstRoot:    dstParent,
		dstRel:     filepath.Base(dst),
		recordSrc:  src,
		recordDst:  dst,
		srcDisplay: src,
		dstDisplay: dst,
		plan:       plan,
		dstPlanRel: dstPlanRel,
	})
}

func moveArchivePath(req archiveCrossMoveReq) error {
	renameErr := invokeArchiveRename(req.srcDisplay, req.dstDisplay, func() error {
		if req.srcRoot == req.dstRoot {
			return req.srcRoot.Rename(req.srcRel, req.dstRel)
		}
		return os.Rename(
			filepath.Join(req.srcRoot.Name(), req.srcRel),
			filepath.Join(req.dstRoot.Name(), req.dstRel),
		)
	})
	if renameErr == nil || !errors.Is(renameErr, syscall.EXDEV) {
		return renameErr
	}

	if _, err := req.srcRoot.Lstat(req.srcRel); err != nil {
		return err
	}
	if _, err := req.dstRoot.Lstat(req.dstRel); err == nil {
		return fmt.Errorf("cross-mount destination already exists: %s", req.dstDisplay)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	srcParent, closeSrcParent, err := openRealDirPath(req.srcRoot, filepath.Dir(req.srcRel))
	if err != nil {
		return err
	}
	if closeSrcParent {
		defer srcParent.Close()
	}
	dstParent, closeDstParent, err := openRealDirPath(req.dstRoot, filepath.Dir(req.dstRel))
	if err != nil {
		return err
	}
	if closeDstParent {
		defer dstParent.Close()
	}

	srcBase := filepath.Base(req.srcRel)
	dstBase := filepath.Base(req.dstRel)
	tmpBase := archiveCrossMoveTempBase(dstBase)
	if err := removeEntryConfined(dstParent, tmpBase); err != nil {
		return err
	}

	var crossJournalPath string
	var rec archiveCrossMoveRecord
	if strings.TrimSpace(req.controlDir) != "" {
		crossJournalPath = filepath.Join(req.controlDir, archiveCrossMoveJournalName)
		rec = archiveCrossMoveRecord{
			State:       archiveCrossMovePreparing,
			Op:          req.op,
			Source:      req.recordSrc,
			Destination: req.recordDst,
			Temp:        archiveCrossMoveTemp(req.recordDst),
		}
		if err := writeArchiveJournal(crossJournalPath, rec); err != nil {
			return err
		}
	}

	state := &archiveCopyState{
		buf:     make([]byte, 32*1024),
		dstTree: dstParent,
		links:   map[archiveFileID]string{},
		tmpBase: tmpBase,
	}
	if req.plan != nil && req.plan.root != nil && strings.TrimSpace(req.dstPlanRel) != "" {
		cleanPlanDst := filepath.Clean(req.dstPlanRel)
		state.plan = req.plan
		state.planDstRel = cleanPlanDst
		state.planTmpDirRel = filepath.Dir(cleanPlanDst)
		state.pendingPlanLinks = map[archiveFileID]string{}
	}
	if err := copyTreeConfined(srcParent, srcBase, dstParent, tmpBase, tmpBase, state); err != nil {
		return cleanupFailedCrossMoveTemp(dstParent, tmpBase, crossJournalPath, req.controlDir, err)
	}
	if err := syncRootDir(dstParent); err != nil {
		return cleanupFailedCrossMoveTemp(dstParent, tmpBase, crossJournalPath, req.controlDir, err)
	}

	if crossJournalPath != "" {
		rec.State = archiveCrossMoveCommitting
		if err := writeArchiveJournal(crossJournalPath, rec); err != nil {
			return cleanupFailedCrossMoveTemp(dstParent, tmpBase, crossJournalPath, req.controlDir, err)
		}
	}

	if taskArchiveCrossMoveHook != nil {
		if err := taskArchiveCrossMoveHook("before-rename", req.op, req.srcDisplay, req.dstDisplay); err != nil {
			return err
		}
	}

	if err := dstParent.Rename(tmpBase, dstBase); err != nil {
		return cleanupFailedCrossMoveTemp(dstParent, tmpBase, crossJournalPath, req.controlDir, err)
	}
	if err := syncRootDir(dstParent); err != nil {
		return err
	}
	for id, committedRel := range state.pendingPlanLinks {
		req.plan.links[id] = committedRel
	}

	if taskArchiveCrossMoveHook != nil {
		if err := taskArchiveCrossMoveHook("before-remove", req.op, req.srcDisplay, req.dstDisplay); err != nil {
			return err
		}
	}

	if err := removeEntryConfined(srcParent, srcBase); err != nil {
		return err
	}
	if err := syncRootDir(srcParent); err != nil {
		return err
	}
	if crossJournalPath != "" {
		if err := os.Remove(crossJournalPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := syncDir(req.controlDir); err != nil {
			return err
		}
	}
	return nil
}

func cleanupFailedCrossMoveTemp(dstParent *os.Root, tmpBase, crossJournalPath, controlDir string, cause error) error {
	if rmErr := removeEntryConfined(dstParent, tmpBase); rmErr != nil {
		return errors.Join(cause, rmErr)
	}
	if syncErr := syncRootDir(dstParent); syncErr != nil {
		return errors.Join(cause, syncErr)
	}
	if crossJournalPath != "" {
		if err := os.Remove(crossJournalPath); err != nil && !os.IsNotExist(err) {
			return errors.Join(cause, err)
		}
		if err := syncDir(controlDir); err != nil {
			return errors.Join(cause, err)
		}
	}
	return cause
}

func openRealDirPath(base *os.Root, rel string) (root *os.Root, own bool, err error) {
	clean := filepath.Clean(rel)
	if clean == "." {
		return base, false, nil
	}
	if clean == "" || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return nil, false, fmt.Errorf("path %s escapes root", rel)
	}
	cur := base
	curOwn := false
	for _, seg := range strings.Split(clean, string(filepath.Separator)) {
		next, err := traffic.OpenRealDir(cur, seg)
		if curOwn {
			_ = cur.Close()
		}
		if err != nil {
			return nil, false, err
		}
		cur = next
		curOwn = true
	}
	return cur, true, nil
}

func copyTreeConfined(srcParent *os.Root, srcName string, dstParent *os.Root, dstName, treeRel string, state *archiveCopyState) error {
	info, err := srcParent.Lstat(srcName)
	if err != nil {
		return err
	}
	meta, err := lstatEntryMeta(srcParent, srcName, info)
	if err != nil {
		return err
	}
	mode := info.Mode()
	if mode.IsDir() {
		return copyDirConfined(srcParent, srcName, info, meta, dstParent, dstName, treeRel, state)
	}
	linked, err := state.tryLinkExisting(meta, treeRel)
	if err != nil {
		return err
	}
	if linked {
		return nil
	}
	switch {
	case mode&os.ModeSymlink != 0:
		target, err := srcParent.Readlink(srcName)
		if err != nil {
			return err
		}
		if err := dstParent.Symlink(target, dstName); err != nil {
			return err
		}
		if err := chownRootEntry(dstParent, dstName, meta); err != nil {
			return err
		}
		if err := copySymlinkACLs(srcParent, srcName, dstParent, dstName); err != nil {
			return err
		}
		if err := setRootEntryTimes(dstParent, dstName, meta); err != nil {
			return err
		}
	case mode.IsRegular():
		if err := copyRegularRootFile(srcParent, srcName, info, meta, dstParent, dstName, state); err != nil {
			return err
		}
	default:
		dstFull := filepath.Join(filepath.Clean(state.dstTree.Name()), treeRel)
		if err := copySpecialRootEntry(srcParent, srcName, dstParent, dstName, dstFull, mode, meta); err != nil {
			return err
		}
	}
	state.recordCopiedEntry(meta, treeRel)
	return nil
}

func copyDirConfined(srcParent *os.Root, srcName string, info fs.FileInfo, meta archiveEntryMeta, dstParent *os.Root, dstName, treeRel string, state *archiveCopyState) error {
	srcSub, err := traffic.OpenRealDir(srcParent, srcName)
	if err != nil {
		return err
	}
	defer srcSub.Close()
	if err := dstParent.Mkdir(dstName, 0o700); err != nil {
		return err
	}
	dstSub, err := traffic.OpenRealDir(dstParent, dstName)
	if err != nil {
		return err
	}
	defer dstSub.Close()
	srcDirFile, err := srcSub.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := srcDirFile.ReadDir(-1)
	closeErr := srcDirFile.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return err
	}
	for _, entry := range entries {
		childRel := filepath.Join(treeRel, entry.Name())
		if err := copyTreeConfined(srcSub, entry.Name(), dstSub, entry.Name(), childRel, state); err != nil {
			return err
		}
	}
	dstDirFile, err := dstSub.Open(".")
	if err != nil {
		return err
	}
	metaErr := chownFile(dstDirFile, meta)
	if metaErr == nil {
		metaErr = copyDirACLs(srcSub, dstDirFile)
	}
	if metaErr == nil {
		metaErr = dstDirFile.Chmod(preserveEntryMode(info.Mode()))
	}
	if metaErr == nil {
		metaErr = setRootEntryTimes(dstParent, dstName, meta)
	}
	if metaErr == nil {
		metaErr = dstDirFile.Sync()
	}
	if err := dstDirFile.Close(); metaErr == nil {
		metaErr = err
	}
	if metaErr != nil {
		return metaErr
	}
	return syncRootDir(dstParent)
}

func copyRegularRootFile(srcParent *os.Root, srcName string, info fs.FileInfo, meta archiveEntryMeta, dstParent *os.Root, dstName string, state *archiveCopyState) error {
	srcFile, err := openStaged(srcParent, srcName)
	if err != nil {
		return err
	}
	defer srcFile.Close()
	opened, err := srcFile.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return fmt.Errorf("archive move entry %s changed during copy", srcName)
	}
	dstFile, err := dstParent.OpenFile(dstName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	committed := false
	closed := false
	defer func() {
		if !closed {
			_ = dstFile.Close()
		}
		if !committed {
			_ = dstParent.Remove(dstName)
		}
	}()
	if _, err := io.CopyBuffer(dstFile, srcFile, state.buf); err != nil {
		return err
	}
	if err := chownFile(dstFile, meta); err != nil {
		return err
	}
	if err := copyFileACLs(srcFile, dstFile); err != nil {
		return err
	}
	if err := dstFile.Chmod(preserveEntryMode(info.Mode())); err != nil {
		return err
	}
	if err := dstFile.Sync(); err != nil {
		return err
	}
	if err := setRootEntryTimes(dstParent, dstName, meta); err != nil {
		return err
	}
	if err := dstFile.Sync(); err != nil {
		return err
	}
	closed = true
	if err := dstFile.Close(); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *taskArchiveFileStage) resolvePendingCrossMove(dataRoot *os.Root) error {
	if s == nil || strings.TrimSpace(s.root) == "" {
		return nil
	}
	journalPath := filepath.Join(s.root, archiveCrossMoveJournalName)
	rec, ok, err := readCrossMoveRecord(journalPath)
	if err != nil || !ok {
		return err
	}
	dataDir := s.resolvedDataDir()
	matched := false
	for _, move := range s.journal.Moves {
		srcRel, srcErr := archiveRelUnder(dataDir, move.Source)
		dstRel, dstErr := archiveRelUnder(dataDir, filepath.Join(s.payload, move.Relative))
		if srcErr != nil || dstErr != nil {
			continue
		}
		switch rec.Op {
		case "stage":
			if rec.Source == srcRel && rec.Destination == dstRel {
				matched = true
			}
		case "stage-rollback":
			if rec.Source == dstRel && rec.Destination == srcRel {
				matched = true
			}
		}
		if matched {
			break
		}
	}
	if !matched || rec.Temp != archiveCrossMoveTemp(rec.Destination) || !validCrossMoveState(rec.State) {
		return fmt.Errorf("invalid task archive cross-move journal %q", rec.Op)
	}
	return reconcileCrossMoveOnRoots(rec.State, dataRoot, rec.Source, dataRoot, rec.Destination, rec.Temp, journalPath)
}

func validCrossMoveState(state string) bool {
	return state == archiveCrossMovePreparing || state == archiveCrossMoveCommitting
}

func (s *taskArchiveRestoreFiles) resolvePendingCrossMove() error {
	if s == nil || strings.TrimSpace(s.extracted) == "" {
		return nil
	}
	journalPath := filepath.Join(s.extracted, archiveCrossMoveJournalName)
	rec, ok, err := readValidatedRestoreCrossMove(journalPath, s.moves)
	if err != nil || !ok {
		return err
	}
	srcParent, srcExists, err := openRootIfExists(filepath.Dir(rec.Source))
	if err != nil {
		return err
	}
	if srcExists {
		defer srcParent.Close()
	}
	dstParent, dstExists, err := openRootIfExists(filepath.Dir(rec.Destination))
	if err != nil {
		return err
	}
	if dstExists {
		defer dstParent.Close()
	}
	return reconcileCrossMoveOnRoots(
		rec.State,
		srcParent, filepath.Base(rec.Source),
		dstParent, filepath.Base(rec.Destination),
		filepath.Base(rec.Temp),
		journalPath,
	)
}

func cleanupRestoredCrossMoveTemp(extractedRoot string, moves []restoredArchivePath) error {
	journalPath := filepath.Join(extractedRoot, archiveCrossMoveJournalName)
	rec, ok, err := readValidatedRestoreCrossMove(journalPath, moves)
	if err != nil || !ok {
		return err
	}
	if rec.Op == "restore" {
		if err := removeHostPathConfined(rec.Temp); err != nil {
			return err
		}
	}
	if err := os.Remove(journalPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func readCrossMoveRecord(journalPath string) (archiveCrossMoveRecord, bool, error) {
	raw, err := os.ReadFile(journalPath)
	if os.IsNotExist(err) {
		return archiveCrossMoveRecord{}, false, nil
	}
	if err != nil {
		return archiveCrossMoveRecord{}, false, err
	}
	var rec archiveCrossMoveRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return archiveCrossMoveRecord{}, false, fmt.Errorf("read cross-move journal: %w", err)
	}
	return rec, true, nil
}

func readValidatedRestoreCrossMove(journalPath string, moves []restoredArchivePath) (archiveCrossMoveRecord, bool, error) {
	rec, ok, err := readCrossMoveRecord(journalPath)
	if err != nil || !ok {
		return rec, ok, err
	}
	cleanSrc := filepath.Clean(rec.Source)
	cleanDst := filepath.Clean(rec.Destination)
	matched := false
	for _, move := range moves {
		mSrc := filepath.Clean(move.Source)
		mDst := filepath.Clean(move.Destination)
		switch rec.Op {
		case "restore":
			if cleanSrc == mSrc && cleanDst == mDst {
				matched = true
			}
		case "restore-rollback":
			if cleanSrc == mDst && cleanDst == mSrc {
				matched = true
			}
		}
		if matched {
			break
		}
	}
	if !matched || filepath.Clean(rec.Temp) != archiveCrossMoveTemp(cleanDst) || !validCrossMoveState(rec.State) {
		return archiveCrossMoveRecord{}, false, fmt.Errorf("invalid restore cross-move journal %q", rec.Op)
	}
	return rec, true, nil
}

func openRootIfExists(dir string) (*os.Root, bool, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return root, true, nil
}

func removeHostPathConfined(target string) error {
	parent, exists, err := openRootIfExists(filepath.Dir(target))
	if err != nil || !exists {
		return err
	}
	defer parent.Close()
	if err := removeEntryConfined(parent, filepath.Base(target)); err != nil {
		return err
	}
	return syncRootDir(parent)
}

func removeRelUnderRoot(base *os.Root, rel string) error {
	if base == nil {
		return nil
	}
	parent, own, err := openRealDirPath(base, filepath.Dir(rel))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if own {
		defer parent.Close()
	}
	if err := removeEntryConfined(parent, filepath.Base(rel)); err != nil {
		return err
	}
	return syncRootDir(parent)
}

func removeEntryConfined(parent *os.Root, name string) error {
	if err := parent.RemoveAll(name); err == nil || errors.Is(err, fs.ErrNotExist) || !errors.Is(err, fs.ErrPermission) {
		return err
	}
	info, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return parent.Remove(name)
	}
	sub, err := traffic.OpenRealDir(parent, name)
	if err != nil {
		return err
	}
	dirFile, err := sub.Open(".")
	if err != nil {
		_ = sub.Close()
		return err
	}
	if chmodErr := dirFile.Chmod(preserveEntryMode(info.Mode()) | 0o700); chmodErr != nil {
		_ = dirFile.Close()
		_ = sub.Close()
		return chmodErr
	}
	entries, readErr := dirFile.ReadDir(-1)
	closeErr := dirFile.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		_ = sub.Close()
		return err
	}
	for _, entry := range entries {
		if err := removeEntryConfined(sub, entry.Name()); err != nil {
			_ = sub.Close()
			return err
		}
	}
	if err := sub.Close(); err != nil {
		return err
	}
	return parent.Remove(name)
}

func syncParentRelUnderRoot(base *os.Root, rel string) error {
	if base == nil {
		return nil
	}
	parent, own, err := openRealDirPath(base, filepath.Dir(rel))
	if err != nil {
		return err
	}
	if own {
		defer parent.Close()
	}
	return syncRootDir(parent)
}

func mkdirAllSyncedRoot(root *os.Root, rel string, perm fs.FileMode) error {
	clean := filepath.Clean(rel)
	if clean == "." {
		return nil
	}
	if clean == "" || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return fmt.Errorf("path %s escapes root", rel)
	}
	cur := root
	curOwn := false
	defer func() {
		if curOwn && cur != nil {
			_ = cur.Close()
		}
	}()
	for _, seg := range strings.Split(clean, string(filepath.Separator)) {
		err := cur.Mkdir(seg, perm)
		created := err == nil
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		next, err := traffic.OpenRealDir(cur, seg)
		if err != nil {
			return err
		}
		if created {
			if syncErr := syncRootDir(next); syncErr != nil {
				_ = next.Close()
				return syncErr
			}
			if syncErr := syncRootDir(cur); syncErr != nil {
				_ = next.Close()
				return syncErr
			}
		}
		if curOwn {
			_ = cur.Close()
		}
		cur = next
		curOwn = true
	}
	return nil
}

func mkdirAllSyncedHost(dir string, perm fs.FileMode) error {
	clean := filepath.Clean(dir)
	if clean == "" || clean == "." || clean == string(filepath.Separator) {
		return nil
	}
	if fi, err := os.Stat(clean); err == nil {
		if !fi.IsDir() {
			return &os.PathError{Op: "mkdir", Path: clean, Err: syscall.ENOTDIR}
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	parent := filepath.Dir(clean)
	if parent != clean {
		if err := mkdirAllSyncedHost(parent, perm); err != nil {
			return err
		}
	}
	err := os.Mkdir(clean, perm)
	if errors.Is(err, fs.ErrExist) {
		if fi, statErr := os.Stat(clean); statErr == nil && fi.IsDir() {
			return nil
		}
		return err
	}
	if err != nil {
		return err
	}
	if err := syncDir(clean); err != nil {
		return err
	}
	return syncDir(parent)
}

func reconcileCrossMoveOnRoots(state string, srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel, tmpRel, journalPath string) error {
	dstExists := false
	tmpExists := false
	if dstRoot != nil {
		if _, err := dstRoot.Lstat(dstRel); err == nil {
			dstExists = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if _, err := dstRoot.Lstat(tmpRel); err == nil {
			tmpExists = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	switch {
	case tmpExists && dstExists:
		return fmt.Errorf("unexpected cross-mount move state: both %s and %s exist", tmpRel, dstRel)
	case tmpExists && !dstExists:
		if err := removeRelUnderRoot(dstRoot, tmpRel); err != nil {
			return err
		}
	case dstExists && !tmpExists:
		if state != archiveCrossMoveCommitting {
			return fmt.Errorf("unexpected destination %s exists for uncommitted cross-mount move", dstRel)
		}
		if err := syncParentRelUnderRoot(dstRoot, dstRel); err != nil {
			return err
		}
		if err := removeRelUnderRoot(srcRoot, srcRel); err != nil {
			return err
		}
	}
	if err := os.Remove(journalPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncDir(filepath.Dir(journalPath))
}
