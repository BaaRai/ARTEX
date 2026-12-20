//go:build windows

package db

import "os"

// openSpillFile opens rel through root. Windows has no blocking FIFO at a
// regular file path (named pipes live in their own namespace), so a plain open
// cannot hang; the caller still rejects non-regular entries on the handle.
func openSpillFile(root *os.Root, rel string) (*os.File, error) {
	return root.Open(rel)
}
