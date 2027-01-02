package server

import (
	"os"

	"golang.org/x/sys/windows"
)

// Keep the old handle usable for rollback while allowing Windows to rename
// the file. Every replacement needs the same sharing mode for the next rotation.
func openLogMirror(path string, fresh bool) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	// Append to an existing log at startup without overwriting its first bytes.
	access := uint32(windows.FILE_GENERIC_WRITE &^ windows.FILE_WRITE_DATA)
	disposition := uint32(windows.OPEN_ALWAYS)
	if fresh {
		access = windows.GENERIC_WRITE
		disposition = windows.CREATE_ALWAYS
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	h, err := windows.CreateFile(name, access, share, nil, disposition, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
