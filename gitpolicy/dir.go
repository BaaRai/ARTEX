package gitpolicy

import (
	"os"
	"path/filepath"
	"strings"
)

const maxWalk = 40

// FindGitDir locates the .git directory a git invocation would use.
// It understands -C and --git-dir and otherwise walks parents from cwd.
// It does not run git. ok is false when no repository is visible yet
// (a clone into a new directory).
func FindGitDir(cwd string, args []string) (string, bool) {
	start := cwd
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-C" && i+1 < len(args):
			start = joinAbs(cwd, args[i+1])
			i++
		case strings.HasPrefix(a, "-C") && len(a) > 2:
			start = joinAbs(cwd, a[2:])
		case a == "--git-dir" && i+1 < len(args):
			return resolveGit(joinAbs(cwd, args[i+1]))
		case strings.HasPrefix(a, "--git-dir="):
			return resolveGit(joinAbs(cwd, strings.TrimPrefix(a, "--git-dir=")))
		}
	}
	dir := start
	for n := 0; n < maxWalk; n++ {
		if g, ok := resolveGit(filepath.Join(dir, ".git")); ok {
			return g, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", false
}

func joinAbs(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(base, p)
}

// resolveGit accepts either a .git directory, a work tree whose child is .git,
// or a .git file that points at the real git dir (a worktree or submodule).
func resolveGit(path string) (string, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", false
	}
	if fi.IsDir() {
		return filepath.Clean(path), true
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 4096 {
		return "", false
	}
	line := strings.TrimSpace(string(b))
	const pfx = "gitdir:"
	if !strings.HasPrefix(strings.ToLower(line), pfx) {
		return "", false
	}
	target := strings.TrimSpace(line[len(pfx):])
	if target == "" {
		return "", false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	fi, err = os.Stat(target)
	if err != nil || !fi.IsDir() {
		return "", false
	}
	return filepath.Clean(target), true
}

// NeutralizeDir rewrites gitDir/config and disables non-sample hooks.
// A missing config is not an error. The hooks directory is renamed to
// hooks.artex-off when it contains anything other than *.sample; if that
// name already exists, the non-sample files are removed instead.
func NeutralizeDir(gitDir string) (removed []string, hooks bool, err error) {
	cfgPath := filepath.Join(gitDir, "config")
	b, readErr := os.ReadFile(cfgPath)
	if readErr == nil {
		out, rem := NeutralizeConfig(string(b))
		if len(rem) > 0 {
			if err = os.WriteFile(cfgPath, []byte(out), 0o644); err != nil {
				return nil, false, err
			}
			removed = rem
		}
	} else if !os.IsNotExist(readErr) {
		return nil, false, readErr
	}
	hooks, err = disableHooks(filepath.Join(gitDir, "hooks"))
	if err != nil {
		return removed, false, err
	}
	return removed, hooks, nil
}

func disableHooks(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	var hostile []string
	for _, e := range entries {
		name := e.Name()
		if name == "." || name == ".." || strings.HasSuffix(name, ".sample") {
			continue
		}
		hostile = append(hostile, name)
	}
	if len(hostile) == 0 {
		return false, nil
	}
	off := dir + ".artex-off"
	if _, err := os.Stat(off); os.IsNotExist(err) {
		if err := os.Rename(dir, off); err != nil {
			return false, err
		}
		return true, nil
	}
	for _, name := range hostile {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return false, err
		}
	}
	return true, nil
}
