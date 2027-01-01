//go:build !windows

package server

import "os"

func openLogMirror(path string, fresh bool) (*os.File, error) {
	flags := os.O_APPEND
	if fresh {
		flags = os.O_TRUNC
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|flags, 0o600)
}
