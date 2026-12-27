//go:build linux

package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func encodePosixACLv2(entries []struct {
	tag  uint16
	perm uint16
	id   uint32
}) []byte {
	buf := make([]byte, 4+8*len(entries))
	binary.LittleEndian.PutUint32(buf[:4], 2)
	off := 4
	for _, e := range entries {
		binary.LittleEndian.PutUint16(buf[off:off+2], e.tag)
		binary.LittleEndian.PutUint16(buf[off+2:off+4], e.perm)
		binary.LittleEndian.PutUint32(buf[off+4:off+8], e.id)
		off += 8
	}
	return buf
}

func TestTaskArchiveEXDEVPreservesPosixACLsAndIncompleteRollbackError(t *testing.T) {
	t.Run("preserves_access_and_default_posix_acls", func(t *testing.T) {
		dataDir := t.TempDir()
		taskID := "42"
		aclDir := filepath.Join(dataDir, "tasks", taskID, "acldir")
		if err := os.MkdirAll(aclDir, 0o700); err != nil {
			t.Fatal(err)
		}
		aclFile := filepath.Join(aclDir, "secret.txt")
		if err := os.WriteFile(aclFile, []byte("restricted"), 0o600); err != nil {
			t.Fatal(err)
		}
		plainChild := filepath.Join(aclDir, "plain.txt")
		if err := os.WriteFile(plainChild, []byte("plain"), 0o600); err != nil {
			t.Fatal(err)
		}
		aclPipe := filepath.Join(aclDir, "aclpipe")
		if err := unix.Mkfifo(aclPipe, 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}

		uid := uint32(os.Geteuid())
		fileACL := encodePosixACLv2([]struct {
			tag  uint16
			perm uint16
			id   uint32
		}{
			{tag: 0x01, perm: 6, id: 0xffffffff}, // user::rw-
			{tag: 0x02, perm: 4, id: uid},        // user:<self>:r--
			{tag: 0x04, perm: 0, id: 0xffffffff}, // group::---
			{tag: 0x10, perm: 4, id: 0xffffffff}, // mask::r-- -> mode becomes 0640!
			{tag: 0x20, perm: 0, id: 0xffffffff}, // other::---
		})
		fifoACL := encodePosixACLv2([]struct {
			tag  uint16
			perm uint16
			id   uint32
		}{
			{tag: 0x01, perm: 6, id: 0xffffffff}, // user::rw-
			{tag: 0x02, perm: 0, id: uid},        // user:<self>:--- (explicit denial)
			{tag: 0x04, perm: 6, id: 0xffffffff}, // group::rw-
			{tag: 0x10, perm: 6, id: 0xffffffff}, // mask::rw- -> mode 0660
			{tag: 0x20, perm: 0, id: 0xffffffff}, // other::---
		})
		dirAccessACL := encodePosixACLv2([]struct {
			tag  uint16
			perm uint16
			id   uint32
		}{
			{tag: 0x01, perm: 7, id: 0xffffffff}, // user::rwx
			{tag: 0x02, perm: 5, id: uid},        // user:<self>:r-x
			{tag: 0x04, perm: 0, id: 0xffffffff}, // group::---
			{tag: 0x10, perm: 5, id: 0xffffffff}, // mask::r-x
			{tag: 0x20, perm: 0, id: 0xffffffff}, // other::---
		})
		dirDefaultACL := encodePosixACLv2([]struct {
			tag  uint16
			perm uint16
			id   uint32
		}{
			{tag: 0x01, perm: 7, id: 0xffffffff}, // user::rwx
			{tag: 0x02, perm: 4, id: uid},        // user:<self>:r--
			{tag: 0x04, perm: 0, id: 0xffffffff}, // group::---
			{tag: 0x10, perm: 4, id: 0xffffffff}, // mask::r--
			{tag: 0x20, perm: 0, id: 0xffffffff}, // other::---
		})

		f, err := os.Open(aclFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Fsetxattr(int(f.Fd()), posixACLAccessXattr, fileACL, 0); err != nil {
			_ = f.Close()
			if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) {
				t.Skipf("filesystem does not support POSIX ACLs: %v", err)
			}
			t.Fatalf("set file ACL: %v", err)
		}
		wantFileACL, _, err := readFDXattr(int(f.Fd()), posixACLAccessXattr)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}

		d, err := os.Open(aclDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Fsetxattr(int(d.Fd()), posixACLAccessXattr, dirAccessACL, 0); err != nil {
			_ = d.Close()
			t.Fatalf("set dir access ACL: %v", err)
		}
		if err := unix.Fsetxattr(int(d.Fd()), posixACLDefaultXattr, dirDefaultACL, 0); err != nil {
			_ = d.Close()
			t.Fatalf("set dir default ACL: %v", err)
		}
		if err := unix.Lsetxattr(aclPipe, posixACLAccessXattr, fifoACL, 0); err != nil {
			_ = d.Close()
			t.Fatalf("set fifo access ACL: %v", err)
		}
		wantPipeACL, _, err := readXattr(func(dest []byte) (int, error) {
			return unix.Lgetxattr(aclPipe, posixACLAccessXattr, dest)
		})
		if err != nil {
			_ = d.Close()
			t.Fatal(err)
		}
		wantDirAccessACL, _, err := readFDXattr(int(d.Fd()), posixACLAccessXattr)
		if err != nil {
			_ = d.Close()
			t.Fatal(err)
		}
		wantDirDefaultACL, _, err := readFDXattr(int(d.Fd()), posixACLDefaultXattr)
		_ = d.Close()
		if err != nil {
			t.Fatal(err)
		}

		assertACLMatch := func(stageName, dirPath, filePath, childPath, pipePath string) {
			t.Helper()
			sf, err := os.Open(filePath)
			if err != nil {
				t.Fatal(err)
			}
			gotFileACL, ok, err := readFDXattr(int(sf.Fd()), posixACLAccessXattr)
			_ = sf.Close()
			if err != nil || !ok || !bytes.Equal(gotFileACL, wantFileACL) {
				t.Fatalf("%s file access ACL mismatch: ok=%v err=%v got=%x want=%x", stageName, ok, err, gotFileACL, wantFileACL)
			}
			gotPipeACL, okP, errP := readXattr(func(dest []byte) (int, error) {
				return unix.Lgetxattr(pipePath, posixACLAccessXattr, dest)
			})
			if errP != nil || !okP || !bytes.Equal(gotPipeACL, wantPipeACL) {
				t.Fatalf("%s FIFO access ACL mismatch: ok=%v err=%v got=%x want=%x", stageName, okP, errP, gotPipeACL, wantPipeACL)
			}
			sd, err := os.Open(dirPath)
			if err != nil {
				t.Fatal(err)
			}
			gotDirAccess, okA, errA := readFDXattr(int(sd.Fd()), posixACLAccessXattr)
			gotDirDefault, okD, errD := readFDXattr(int(sd.Fd()), posixACLDefaultXattr)
			_ = sd.Close()
			if errA != nil || !okA || !bytes.Equal(gotDirAccess, wantDirAccessACL) {
				t.Fatalf("%s dir access ACL mismatch: ok=%v err=%v", stageName, okA, errA)
			}
			if errD != nil || !okD || !bytes.Equal(gotDirDefault, wantDirDefaultACL) {
				t.Fatalf("%s dir default ACL mismatch: ok=%v err=%v", stageName, okD, errD)
			}
			cf, err := os.Open(childPath)
			if err != nil {
				t.Fatal(err)
			}
			_, hasChildACL, err := readFDXattr(int(cf.Fd()), posixACLAccessXattr)
			_ = cf.Close()
			if err != nil {
				t.Fatal(err)
			}
			if hasChildACL {
				t.Fatalf("%s plain sibling file unexpectedly inherited an extended ACL", stageName)
			}
		}

		injectEXDEVOnTaskMoves(t)
		stage, err := stageTaskArchiveFiles(dataDir, 71, taskID, 73)
		if err != nil {
			t.Fatalf("stageTaskArchiveFiles with ACLs under EXDEV: %v", err)
		}
		stagedDir := filepath.Join(stage.payload, "files", "tasks", taskID, "acldir")
		assertACLMatch("staged", stagedDir, filepath.Join(stagedDir, "secret.txt"), filepath.Join(stagedDir, "plain.txt"), filepath.Join(stagedDir, "aclpipe"))

		if err := stage.rollback(); err != nil {
			t.Fatalf("stage.rollback with ACLs under EXDEV: %v", err)
		}
		assertACLMatch("rolled-back", aclDir, aclFile, plainChild, aclPipe)
	})

	t.Run("clears_inherited_parent_default_acl_when_source_has_no_acl", func(t *testing.T) {
		dataDir := t.TempDir()
		taskID := "42"
		plainDir := filepath.Join(dataDir, "tasks", taskID, "sub")
		if err := os.MkdirAll(plainDir, 0o750); err != nil {
			t.Fatal(err)
		}
		plainFile := filepath.Join(plainDir, "file.txt")
		if err := os.WriteFile(plainFile, []byte("no acl"), 0o600); err != nil {
			t.Fatal(err)
		}
		plainPipe := filepath.Join(plainDir, "plainpipe")
		if err := unix.Mkfifo(plainPipe, 0o640); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		if err := os.Chmod(plainDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(plainFile, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(plainPipe, 0o640); err != nil {
			t.Fatal(err)
		}

		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "73")
		destFilesDir := filepath.Join(stageRoot, "payload", "files", "tasks")
		if err := os.MkdirAll(destFilesDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Put a named-user default ACL on destFilesDir so newly created children inherit an ACL from the kernel.
		uid := uint32(os.Geteuid())
		defaultACL := encodePosixACLv2([]struct {
			tag  uint16
			perm uint16
			id   uint32
		}{
			{tag: 0x01, perm: 7, id: 0xffffffff},
			{tag: 0x02, perm: 7, id: uid},
			{tag: 0x04, perm: 0, id: 0xffffffff},
			{tag: 0x10, perm: 7, id: 0xffffffff},
			{tag: 0x20, perm: 0, id: 0xffffffff},
		})
		df, err := os.Open(destFilesDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Fsetxattr(int(df.Fd()), posixACLDefaultXattr, defaultACL, 0); err != nil {
			_ = df.Close()
			if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) {
				t.Skipf("filesystem does not support POSIX ACLs: %v", err)
			}
			t.Fatalf("set dest parent default ACL: %v", err)
		}
		_ = df.Close()

		journal := archiveStageJournal{
			ArchiveID: 73,
			TaskID:    taskID,
			Moves: []archiveFileMove{
				{Source: filepath.Join(dataDir, "tasks", taskID), Relative: filepath.Join("files", "tasks", taskID)},
			},
		}
		if err := writeArchiveJournal(filepath.Join(stageRoot, "journal.json"), journal); err != nil {
			t.Fatal(err)
		}
		injectEXDEVOnTaskMoves(t)
		stage, err := stageTaskArchiveFiles(dataDir, 73, taskID, 73)
		if err != nil {
			t.Fatalf("stageTaskArchiveFiles into ACL-default parent under EXDEV: %v", err)
		}

		stagedSub := filepath.Join(stage.payload, "files", "tasks", taskID, "sub")
		stagedFile := filepath.Join(stagedSub, "file.txt")
		sd, err := os.Open(stagedSub)
		if err != nil {
			t.Fatal(err)
		}
		_, hasSubAccess, err := readFDXattr(int(sd.Fd()), posixACLAccessXattr)
		if err != nil {
			_ = sd.Close()
			t.Fatal(err)
		}
		_, hasSubDefault, err := readFDXattr(int(sd.Fd()), posixACLDefaultXattr)
		_ = sd.Close()
		if err != nil {
			t.Fatal(err)
		}
		if hasSubAccess || hasSubDefault {
			t.Fatalf("staged dir retained inherited ACLs: access=%v default=%v", hasSubAccess, hasSubDefault)
		}
		sf, err := os.Open(stagedFile)
		if err != nil {
			t.Fatal(err)
		}
		_, hasFileACL, err := readFDXattr(int(sf.Fd()), posixACLAccessXattr)
		_ = sf.Close()
		if err != nil {
			t.Fatal(err)
		}
		if hasFileACL {
			t.Fatal("staged file retained inherited parent access ACL")
		}
		stagedPipe := filepath.Join(stagedSub, "plainpipe")
		_, hasPipeACL, err := readXattr(func(dest []byte) (int, error) {
			return unix.Lgetxattr(stagedPipe, posixACLAccessXattr, dest)
		})
		if err != nil {
			t.Fatal(err)
		}
		if hasPipeACL {
			t.Fatal("staged FIFO retained inherited parent access ACL")
		}
		if fi, err := os.Lstat(stagedPipe); err != nil || fi.Mode().Perm() != 0o640 {
			t.Fatalf("staged FIFO mode = %v, want 0640 (err=%v)", fi.Mode().Perm(), err)
		}
		if fi, err := os.Lstat(stagedFile); err != nil || fi.Mode().Perm() != 0o640 {
			t.Fatalf("staged file mode = %v, want 0640 (err=%v)", fi.Mode().Perm(), err)
		}
		if fi, err := os.Lstat(stagedSub); err != nil || fi.Mode().Perm() != 0o750 {
			t.Fatalf("staged dir mode = %v, want 0750 (err=%v)", fi.Mode().Perm(), err)
		}
	})

	t.Run("stage_marks_incomplete_rollback_so_caller_keeps_barrier", func(t *testing.T) {
		dataDir := t.TempDir()
		taskID := "42"
		srcTask := filepath.Join(dataDir, "tasks", taskID, "main", "evidence.txt")
		srcSpill := filepath.Join(dataDir, "spill", "tasks", taskID, "output.txt")
		for path, body := range map[string]string{srcTask: "keep me", srcSpill: "spill"} {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		errInjected := errors.New("simulated stage and rollback failure")
		injectEXDEVOnTaskMoves(t)
		taskArchiveCrossMoveHook = func(phase, op, src, _ string) error {
			if op == "stage" && strings.Contains(src, string(filepath.Separator)+"spill"+string(filepath.Separator)) && phase == "before-rename" {
				return errInjected
			}
			if op == "stage-rollback" && phase == "before-remove" {
				return errInjected
			}
			return nil
		}
		_, err := stageTaskArchiveFiles(dataDir, 74, taskID, 73)
		if err == nil || !errors.Is(err, errTaskArchiveRollbackIncomplete) {
			t.Fatalf("expected errTaskArchiveRollbackIncomplete, got %v", err)
		}
	})

	t.Run("install_marks_incomplete_rollback_so_caller_retains_extracted", func(t *testing.T) {
		dataDir := t.TempDir()
		extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "72-incomplete")
		srcTask := filepath.Join(extracted, "files", "tasks", "42")
		srcSpill := filepath.Join(extracted, "files", "spill", "tasks", "42")
		if err := os.MkdirAll(filepath.Join(srcTask, "main"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcTask, "main", "evidence.txt"), []byte("keep me"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(srcSpill, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcSpill, "output.txt"), []byte("spill"), 0o600); err != nil {
			t.Fatal(err)
		}
		errInjected := errors.New("simulated install and rollback failure")
		injectEXDEVOnTaskMoves(t)
		taskArchiveCrossMoveHook = func(phase, op, src, _ string) error {
			if op == "restore" && strings.Contains(src, string(filepath.Separator)+"spill"+string(filepath.Separator)) {
				// Succeed on task dir first, then fail when moving spill dir.
				if phase == "before-rename" {
					return errInjected
				}
			}
			if op == "restore-rollback" && phase == "before-remove" {
				return errInjected
			}
			return nil
		}
		_, err := installTaskArchiveFiles(dataDir, extracted, "42", 72, ExecPrivilege{})
		if err == nil || !errors.Is(err, errTaskArchiveRollbackIncomplete) {
			t.Fatalf("expected errTaskArchiveRollbackIncomplete, got %v", err)
		}
	})

	t.Run("acl_copy_failure_leaves_source_untouched_and_cleans_temp", func(t *testing.T) {
		errACLFail := errors.New("simulated ACL preservation error")

		for _, tc := range []struct {
			name  string
			phase string
			empty bool
		}{
			{name: "file_acl_failure", phase: "copy-file-acl"},
			{name: "empty_dir_acl_failure", phase: "copy-dir-acl", empty: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dataDir := t.TempDir()
				taskID := "42"
				subDir := filepath.Join(dataDir, "tasks", taskID, "acldir")
				if err := os.MkdirAll(subDir, 0o700); err != nil {
					t.Fatal(err)
				}
				srcFile := filepath.Join(subDir, "secret.txt")
				if !tc.empty {
					if err := os.WriteFile(srcFile, []byte("keep-acl"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				uid := uint32(os.Geteuid())
				dirACL := encodePosixACLv2([]struct {
					tag  uint16
					perm uint16
					id   uint32
				}{
					{tag: 0x01, perm: 7, id: 0xffffffff},
					{tag: 0x02, perm: 5, id: uid},
					{tag: 0x04, perm: 0, id: 0xffffffff},
					{tag: 0x10, perm: 5, id: 0xffffffff},
					{tag: 0x20, perm: 0, id: 0xffffffff},
				})
				if err := unix.Setxattr(subDir, posixACLAccessXattr, dirACL, 0); err != nil {
					if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) {
						t.Skipf("filesystem does not support POSIX ACLs: %v", err)
					}
					t.Fatalf("set dir ACL: %v", err)
				}

				injectEXDEVOnTaskMoves(t)
				taskArchiveCrossMoveHook = func(phase, _, _, _ string) error {
					if phase == tc.phase {
						return errACLFail
					}
					return nil
				}

				_, err := stageTaskArchiveFiles(dataDir, 75, taskID, 75)
				if !errors.Is(err, errACLFail) {
					t.Fatalf("expected ACL failure error, got %v", err)
				}
				if !tc.empty {
					if got, err := os.ReadFile(srcFile); err != nil || string(got) != "keep-acl" {
						t.Fatalf("source file lost after ACL error: got=%q err=%v", got, err)
					}
				}
				gotDirACL, ok, err := readXattr(func(dest []byte) (int, error) {
					return unix.Getxattr(subDir, posixACLAccessXattr, dest)
				})
				if err != nil || !ok || !bytes.Equal(gotDirACL, dirACL) {
					t.Fatalf("source dir ACL changed after failure: ok=%v err=%v", ok, err)
				}
				stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "75")
				if _, err := os.Lstat(stageRoot); !os.IsNotExist(err) {
					t.Fatalf("staging root still exists after rolled-back ACL failure: %v", err)
				}
			})
		}

		t.Run("restore_acl_failure_leaves_extracted_and_no_temp", func(t *testing.T) {
			dataDir := t.TempDir()
			extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "76-acl")
			srcFile := filepath.Join(extracted, "files", "tasks", "42", "main", "evidence.txt")
			if err := os.MkdirAll(filepath.Dir(srcFile), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(srcFile, []byte("restore-me"), 0o600); err != nil {
				t.Fatal(err)
			}
			injectEXDEVOnTaskMoves(t)
			taskArchiveCrossMoveHook = func(phase, _, _, _ string) error {
				if phase == "copy-file-acl" {
					return errACLFail
				}
				return nil
			}
			if _, err := installTaskArchiveFiles(dataDir, extracted, "42", 76, ExecPrivilege{}); !errors.Is(err, errACLFail) {
				t.Fatalf("expected ACL failure on restore, got %v", err)
			}
			if got, err := os.ReadFile(srcFile); err != nil || string(got) != "restore-me" {
				t.Fatalf("extracted file lost after ACL error: got=%q err=%v", got, err)
			}
			dstTask := filepath.Join(dataDir, "tasks", "42")
			if _, err := os.Lstat(dstTask); !os.IsNotExist(err) {
				t.Fatalf("restore destination should not exist after ACL failure: %v", err)
			}
			tmpPath := archiveCrossMoveTemp(dstTask)
			if _, err := os.Lstat(tmpPath); !os.IsNotExist(err) {
				t.Fatalf("temp path %s left behind after ACL failure: %v", tmpPath, err)
			}
			if _, err := os.Lstat(filepath.Join(extracted, archiveCrossMoveJournalName)); !os.IsNotExist(err) {
				t.Fatalf("cross-move.json left behind after ACL failure: %v", err)
			}
		})
	})

	t.Run("restore_parent_entry_and_journal_present_before_move_publish", func(t *testing.T) {
		dataDir := t.TempDir()
		restoreParent := filepath.Join(taskArchiveRoot(dataDir), ".restore")
		extracted := filepath.Join(restoreParent, "77-journal")
		srcFile := filepath.Join(extracted, "files", "tasks", "42", "main", "evidence.txt")
		if err := os.MkdirAll(filepath.Dir(srcFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(srcFile, []byte("durable"), 0o600); err != nil {
			t.Fatal(err)
		}
		injectEXDEVOnTaskMoves(t)
		sawJournalBeforePublish := false
		taskArchiveCrossMoveHook = func(phase, op, _, _ string) error {
			if phase == "before-rename" && op == "restore" {
				entries, err := os.ReadDir(restoreParent)
				if err != nil {
					return err
				}
				found := false
				for _, e := range entries {
					if e.Name() == filepath.Base(extracted) {
						found = true
						break
					}
				}
				if !found {
					return errors.New("extracted dir missing from .restore")
				}
				if _, err := os.Stat(filepath.Join(extracted, "restore-journal.json")); err != nil {
					return err
				}
				sawJournalBeforePublish = true
			}
			return nil
		}
		installed, err := installTaskArchiveFiles(dataDir, extracted, "42", 77, ExecPrivilege{})
		if err != nil {
			t.Fatalf("installTaskArchiveFiles: %v", err)
		}
		if !sawJournalBeforePublish {
			t.Fatal("before-rename hook did not observe .restore entry and restore-journal.json")
		}
		if err := installed.commit(); err != nil {
			t.Fatalf("installed.commit: %v", err)
		}
	})

	t.Run("replay_setup_failure_rolls_back_staged_moves_and_keeps_incomplete_marker", func(t *testing.T) {
		dataDir := t.TempDir()
		taskID := "42"
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "78")
		payloadDir := filepath.Join(stageRoot, "payload")
		if err := os.MkdirAll(payloadDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Force mkdirAllSyncedHost(stage.payload/files) in replay to fail with ENOTDIR,
		// so rollback also sees ENOTDIR on stagedRel and marks rollback incomplete.
		if err := os.WriteFile(filepath.Join(payloadDir, "files"), []byte("blocker"), 0o600); err != nil {
			t.Fatal(err)
		}
		journal := archiveStageJournal{
			ArchiveID: 78,
			TaskID:    taskID,
			Moves: []archiveFileMove{{
				Source:   filepath.Join(dataDir, "tasks", taskID),
				Relative: filepath.Join("files", "tasks", taskID),
			}},
		}
		if err := writeArchiveJournal(filepath.Join(stageRoot, "journal.json"), journal); err != nil {
			t.Fatal(err)
		}
		_, err := stageTaskArchiveFiles(dataDir, 78, taskID, 78)
		if err == nil || !errors.Is(err, errTaskArchiveRollbackIncomplete) {
			t.Fatalf("expected errTaskArchiveRollbackIncomplete on corrupt replay setup, got %v", err)
		}
		if _, statErr := os.Lstat(stageRoot); statErr != nil {
			t.Fatalf("expected stage root retained when replay rollback is incomplete: %v", statErr)
		}

		// When payload/files is missing under a read-only payload dir, mkdirAllSyncedHost
		// fails cleanly and rollbackStage removes the staging root without marking incomplete.
		if os.Geteuid() != 0 {
			dataDirClean := t.TempDir()
			stageRootClean := filepath.Join(taskArchiveRoot(dataDirClean), ".staging", "79")
			payloadClean := filepath.Join(stageRootClean, "payload")
			if err := os.MkdirAll(payloadClean, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := writeArchiveJournal(filepath.Join(stageRootClean, "journal.json"), archiveStageJournal{
				ArchiveID: 79,
				TaskID:    taskID,
				Moves: []archiveFileMove{{
					Source:   filepath.Join(dataDirClean, "tasks", taskID),
					Relative: filepath.Join("files", "tasks", taskID),
				}},
			}); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(payloadClean, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(payloadClean, 0o700) })

			_, err = stageTaskArchiveFiles(dataDirClean, 79, taskID, 79)
			if err == nil || errors.Is(err, errTaskArchiveRollbackIncomplete) {
				t.Fatalf("expected clean rollback error without errTaskArchiveRollbackIncomplete, got %v", err)
			}
			if _, statErr := os.Lstat(stageRootClean); !os.IsNotExist(statErr) {
				t.Fatalf("staging root should be cleaned after successful replay rollback: %v", statErr)
			}
		}
	})
}
