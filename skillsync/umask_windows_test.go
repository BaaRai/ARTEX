//go:build windows

package skillsync

func umaskSet(m int) int { return m }
