//go:build !unix

package server

import "os"

// LockDownKeyDir creates keyDir if missing; POSIX chmod 0700 enforcement is Unix-only.
func LockDownKeyDir(keyDir string) error {
	if keyDir == "" {
		return nil
	}
	return os.MkdirAll(keyDir, 0o700)
}

// IsolationSelfTest fails: agent processes cannot run as another identity on this
// platform, so they are never isolated from the server.
func IsolationSelfTest(p ExecPrivilege, t IsolationTargets) error {
	return errExecUnsupported
}
