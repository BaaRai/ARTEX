// Package mitredata provides on-demand downloading and local disk caching for
// large MITRE framework datasets (ATT&CK, D3FEND, FiGHT, EMB3D) so they do
// not need to be committed or embedded in the repository.
package mitredata

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// EnvDataDir overrides the local cache directory for MITRE datasets.
	EnvDataDir = "ARTEX_MITRE_DATA_DIR"
	// EnvOffline disables network downloads when set to 1/true/yes/on.
	EnvOffline = "ARTEX_MITRE_OFFLINE"
)

var (
	locksMu sync.Mutex
	locks   = map[string]*sync.Mutex{}
)

func fileLock(name string) *sync.Mutex {
	locksMu.Lock()
	defer locksMu.Unlock()
	if m, ok := locks[name]; ok {
		return m
	}
	m := &sync.Mutex{}
	locks[name] = m
	return m
}

// CacheDir returns the directory used to store downloaded MITRE datasets.
// It honors ARTEX_MITRE_DATA_DIR and otherwise falls back to
// <os.UserCacheDir()>/artex/mitre (or <os.TempDir()>/artex-mitre).
func CacheDir() string {
	if dir := strings.TrimSpace(os.Getenv(EnvDataDir)); dir != "" {
		return dir
	}
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "artex", "mitre")
	}
	return filepath.Join(os.TempDir(), "artex-mitre")
}

func isOffline() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvOffline))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// LoadFile returns the contents of filename from CacheDir(), downloading it
// from downloadURL on demand if not cached yet.
func LoadFile(filename, downloadURL string) ([]byte, error) {
	return LoadFileContext(context.Background(), filename, downloadURL)
}

// LoadFileContext is like LoadFile but honors ctx for the HTTP download.
func LoadFileContext(ctx context.Context, filename, downloadURL string) ([]byte, error) {
	clean := filepath.Base(filename)
	if clean == "." || clean == ".." || clean == "" {
		return nil, fmt.Errorf("mitredata: invalid filename %q", filename)
	}

	mu := fileLock(clean)
	mu.Lock()
	defer mu.Unlock()

	cachePath := filepath.Join(CacheDir(), clean)
	if raw, err := os.ReadFile(cachePath); err == nil && len(raw) > 0 {
		return raw, nil
	}

	if isOffline() {
		return nil, fmt.Errorf("mitredata: %s not found in %s (%s=1)", clean, CacheDir(), EnvOffline)
	}
	if strings.TrimSpace(downloadURL) == "" {
		return nil, fmt.Errorf("mitredata: %s not cached and no download URL configured", clean)
	}

	raw, err := download(ctx, downloadURL)
	if err != nil {
		return nil, fmt.Errorf("mitredata: fetch %s: %w", clean, err)
	}
	if err := writeAtomic(cachePath, raw); err != nil {
		return nil, fmt.Errorf("mitredata: cache %s: %w", clean, err)
	}
	return raw, nil
}

func download(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 90 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return io.ReadAll(resp.Body)
}

func writeAtomic(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
