//go:build unix

package db

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO swapped in where the pointer expected a file must not block the
// search: the non-blocking open returns and the handle is rejected as
// non-regular.
func TestSpillFileContainsRejectsFIFO(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "spill.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	budget := int64(spillSearchByteBudget)
	done := make(chan bool, 1)
	go func() { done <- spillFileContains(root, fifo, "marker", &budget) }()
	select {
	case got := <-done:
		if got {
			t.Fatal("FIFO content matched")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("spillFileContains blocked on a FIFO")
	}
}
