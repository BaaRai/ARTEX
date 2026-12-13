// Command artex-identity-shim is the worker-side consumer of the identity lane:
// it is installed once per tool name on the worker PATH (symlinks in
// Dockerfile.worker), so `bash -c "nuclei …"` resolves it before the stock
// /usr/bin/<tool>. It reads the ARTEX_IDENTITY_* env and rewrites argv so the
// bin carries the engagement face when the engagement owns the targets.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/Autumn-27/artex/identity"
)

func main() {
	name := filepath.Base(os.Args[0])
	argv := identity.ApplyBinIdentity(
		os.Getenv(identity.EnvIdentityUserAgent),
		os.Getenv(identity.EnvIdentityOrigins),
		os.Args[1:]...,
	)
	os.Exit(run(name, argv))
}

func run(name string, argv []string) int {
	real, err := stockBin(name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-identity-shim: %s: %v\n", name, err)
		return 127
	}
	cmd := exec.Command(real, argv...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "artex-identity-shim: %s: %v\n", real, err)
		return 1
	}
	return 0
}

// stockBin returns the real tool the shim stands in for: the stock install path
// on the worker image first, then the first PATH hit outside the shim's own
// directory, so the symlink at the front of PATH cannot recurse into itself.
func stockBin(name string) (string, error) {
	cand := filepath.Join("/usr/bin", name)
	if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
		return cand, nil
	}
	selfDir := ""
	if self, serr := os.Executable(); serr == nil {
		selfDir = filepath.Dir(self)
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == selfDir {
			continue
		}
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("no stock binary for %q on this worker", name)
}
