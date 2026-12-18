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
	current := caFileSetFromEnv()
	path := filepath.Join(dir, "_ca", current.key)
	if _, err := os.Lstat(path); err != nil {
		legacy := filepath.Join(dir, "_ca", legacyCAKeyName)
		if _, lerr := os.Lstat(legacy); lerr == nil {
			path = legacy
		}
	}
	return os.Chmod(path, 0o600)
}

// checkCATree has nothing to check off unix, for the same reason.
func checkCATree(dir string) error {
	return nil
}

// caFileCandidates returns every CA filename loadCA may read or create.
func caFileCandidates() []string {
	current, legacy := caFileSetFromEnv(), legacyCAFileSet()
	seen := map[string]bool{}
	var out []string
	for _, name := range []string{current.key, current.cert, current.cer, legacy.key, legacy.cert, legacy.cer} {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// noFollow: off unix the CA files' O_EXCL create (createFile) relies on os.Root
// alone.
const noFollow = 0

// openCADir opens dir/_ca as a root.
func openCADir(dir string) (*os.Root, error) {
	return os.OpenRoot(filepath.Join(dir, "_ca"))
}

// readCAKey reads the CA key named name under the _ca root ca.
func readCAKey(ca *os.Root, name string) ([]byte, error) {
	return ca.ReadFile(name)
}
