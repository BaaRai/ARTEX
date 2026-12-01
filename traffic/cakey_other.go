//go:build !unix

package traffic

import (
	"os"
	"path/filepath"
)

// restrictCAKey restricts the CA key under the traffic directory dir. Off unix
// there are no mode bits to protect the key with and no executor identity to
// protect it from (the isolation self-test fails there), so it stays a plain
// chmod, as before.
func restrictCAKey(dir string) error {
	return os.Chmod(filepath.Join(dir, "_ca", "mitmproxy-ca.pem"), 0o600)
}

// checkCATree has nothing to check off unix, for the same reason: the CA files
// stay as go-mitmproxy writes them.
func checkCATree(dir string) error {
	return nil
}
