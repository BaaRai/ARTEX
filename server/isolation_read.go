package server

import (
	"io"
	"os"
)

// isolationSecretReadable checks whether a secret's contents are accessible.
// Opening it alone may succeed even when reading is denied by the filesystem.
func isolationSecretReadable(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var byteRead [1]byte
	n, err := f.Read(byteRead[:])
	// An empty file is accessible too; no bytes are needed to prove that.
	return n > 0 || err == io.EOF
}
