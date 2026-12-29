//go:build unix && !linux

package gitpolicy

import "golang.org/x/sys/unix"

const dirAccess = unix.O_RDONLY
