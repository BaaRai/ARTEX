//go:build !windows

package skillsync

import "syscall"

func umaskSet(m int) int { return syscall.Umask(m) }
