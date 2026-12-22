//go:build unix

package db

import (
	"os"
	"syscall"
)

// openSpillFile opens rel through root without blocking on a FIFO: O_NONBLOCK
// makes the open return even when no writer is attached. The caller rejects
// non-regular entries on the opened handle.
func openSpillFile(root *os.Root, rel string) (*os.File, error) {
	return root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
