package gitpolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maxWalk = 40

// FindGitDir locates the .git directory a git invocation would use.
// It understands chained -C, --git-dir and GIT_DIR, and otherwise walks
// parents from the resulting directory. It does not run git.
// An empty path and a nil error means no repository is visible yet, which is
// the case for a clone into a new directory. A symlinked .git is an error:
// git would follow it, and neutralizing through it would write outside the
// path the caller named.
func FindGitDir(cwd string, args []string, environ []string) (string, error) {
	base := cwd
	fromCmd := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		switch {
		case a == "-C" && i+1 < len(args):
			base = joinAbs(base, args[i+1])
			i++
		case strings.HasPrefix(a, "-C") && len(a) > 2:
			base = joinAbs(base, a[2:])
		case a == "--git-dir" && i+1 < len(args):
			fromCmd = args[i+1]
			i++
		case strings.HasPrefix(a, "--git-dir="):
			fromCmd = strings.TrimPrefix(a, "--git-dir=")
		}
	}
	if fromCmd != "" {
		return resolveGit(joinAbs(base, fromCmd))
	}
	if v := environValue(environ, "GIT_DIR"); v != "" {
		return resolveGit(joinAbs(base, v))
	}
	dir := base
	for n := 0; n < maxWalk; n++ {
		g, err := resolveGit(filepath.Join(dir, ".git"))
		if err != nil || g != "" {
			return g, err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", nil
}

func environValue(environ []string, key string) string {
	pfx := key + "="
	for i := len(environ) - 1; i >= 0; i-- {
		if strings.HasPrefix(environ[i], pfx) {
			return environ[i][len(pfx):]
		}
	}
	return ""
}

func joinAbs(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(base, p)
}

// resolveGit accepts a .git directory or a .git file that points at the real
// git dir (a worktree or submodule). A symlink is refused.
func resolveGit(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	if fi.IsDir() {
		return filepath.Clean(path), nil
	}
	if !fi.Mode().IsRegular() {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 4096 {
		return "", err
	}
	line := strings.TrimSpace(string(b))
	const pfx = "gitdir:"
	if !strings.HasPrefix(strings.ToLower(line), pfx) {
		return "", nil
	}
	target := strings.TrimSpace(line[len(pfx):])
	if target == "" {
		return "", nil
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	tfi, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if tfi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", ErrSymlink, target)
	}
	if !tfi.IsDir() {
		return "", nil
	}
	return filepath.Clean(target), nil
}

// NeutralizeDir rewrites gitDir/config and disables non-sample hooks.
// A missing config is not an error. The hooks directory is renamed to
// hooks.artex-off when it contains anything other than *.sample; if that
// name already exists, the non-sample files are removed instead.
// Symlinked config or hooks are refused and left untouched.
func NeutralizeDir(gitDir string) (removed []string, hooks bool, err error) {
	fi, err := os.Lstat(gitDir)
	if err != nil {
		return nil, false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("%w: %s", ErrSymlink, gitDir)
	}
	if !fi.IsDir() {
		return nil, false, fmt.Errorf("gitpolicy: %s is not a directory", gitDir)
	}
	removed, err = neutralizeConfigFile(gitDir)
	if err != nil {
		return nil, false, err
	}
	hooks, err = disableHooks(gitDir)
	if err != nil {
		return removed, false, err
	}
	return removed, hooks, nil
}

func neutralizeConfigFile(gitDir string) ([]string, error) {
	data, err := readNoFollow(gitDir, "config")
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	out, removed := NeutralizeConfig(string(data))
	if len(removed) == 0 {
		return nil, nil
	}
	if err := writeNoFollow(gitDir, "config", []byte(out)); err != nil {
		return nil, err
	}
	return removed, nil
}
