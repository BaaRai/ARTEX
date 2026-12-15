package agent

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func newCodexHome() (string, error) {
	const root = "/dev/shm"
	var fs unix.Statfs_t
	if unix.Statfs(root, &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		return "", errors.New("ChatGPT requires a memory-backed /dev/shm")
	}
	return os.MkdirTemp(root, "artex-codex-")
}
