package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// draftRetention is how long pre-task upload staging under <data>/drafts is kept
// when no delete request reaches the server (closed tab, old client, crash).
var draftRetention = 7 * 24 * time.Hour

// cleanupStaleDrafts removes pre-task upload directories older than draftRetention.
// Only real directories directly under <data>/drafts are touched; symlinks and
// unrelated entries are left alone.
func cleanupStaleDrafts(dataDir string, now time.Time) error {
	draftsDir := filepath.Join(dataDir, "drafts")
	entries, err := os.ReadDir(draftsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read drafts directory: %w", err)
	}
	cutoff := now.Add(-draftRetention)
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			errs = append(errs, fmt.Errorf("stat draft %s: %w", entry.Name(), err))
			continue
		}
		if !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(draftsDir, entry.Name())); err != nil {
			errs = append(errs, fmt.Errorf("remove stale draft %s: %w", entry.Name(), err))
		}
	}
	return errors.Join(errs...)
}
