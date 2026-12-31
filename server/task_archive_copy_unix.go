//go:build unix

package server

import (
	"errors"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type archiveEntryMeta struct {
	uid   int
	gid   int
	atim  unix.Timespec
	mtim  unix.Timespec
	dev   int
	fsDev uint64
	ino   uint64
	nlink uint64
}

func lstatEntryMeta(root *os.Root, name string, _ fs.FileInfo) (archiveEntryMeta, error) {
	dir, err := root.Open(".")
	if err != nil {
		return archiveEntryMeta{}, err
	}
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return archiveEntryMeta{}, err
	}
	return archiveEntryMeta{
		uid:   int(st.Uid),
		gid:   int(st.Gid),
		atim:  st.Atim,
		mtim:  st.Mtim,
		dev:   int(st.Rdev),
		fsDev: uint64(st.Dev),
		ino:   st.Ino,
		nlink: uint64(st.Nlink),
	}, nil
}

func (m archiveEntryMeta) fileID() (archiveFileID, bool) {
	return archiveFileID{dev: m.fsDev, ino: m.ino}, true
}

func (m archiveEntryMeta) hardLinkKey() (archiveFileID, bool) {
	if m.nlink <= 1 {
		return archiveFileID{}, false
	}
	return m.fileID()
}

func chownFile(f *os.File, meta archiveEntryMeta) error {
	err := f.Chown(meta.uid, meta.gid)
	if err != nil && errors.Is(err, syscall.EPERM) {
		var st unix.Stat_t
		if statErr := unix.Fstat(int(f.Fd()), &st); statErr == nil && int(st.Uid) == meta.uid && int(st.Gid) == meta.gid {
			return nil
		}
	}
	return err
}

func chownRootEntry(root *os.Root, name string, meta archiveEntryMeta) error {
	err := root.Lchown(name, meta.uid, meta.gid)
	if err != nil && errors.Is(err, syscall.EPERM) {
		if dstMeta, statErr := lstatEntryMeta(root, name, nil); statErr == nil && dstMeta.uid == meta.uid && dstMeta.gid == meta.gid {
			return nil
		}
	}
	return err
}

func setRootEntryTimes(root *os.Root, name string, meta archiveEntryMeta) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return unix.UtimesNanoAt(int(dir.Fd()), name, []unix.Timespec{meta.atim, meta.mtim}, unix.AT_SYMLINK_NOFOLLOW)
}

func syncRootDir(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
