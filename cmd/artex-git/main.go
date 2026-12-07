//go:build unix

// Command artex-git replaces /usr/bin/git and /usr/lib/git-core/git in the
// worker image. Before the real dispatcher runs it strips code-executing keys
// from the repository config and disables non-sample hooks, then forces the
// same keys off on the command line so a later -c cannot turn them back on.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Autumn-27/artex/gitpolicy"
)

func main() {
	os.Exit(run())
}

func run() int {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "/"
	}
	args := os.Args[1:]
	gitDir, err := gitpolicy.FindGitDir(cwd, args, os.Environ())
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-git: %s\n", err.Error())
		return 1
	}
	if gitDir != "" {
		if _, _, err := gitpolicy.NeutralizeDir(gitDir); err != nil {
			fmt.Fprintf(os.Stderr, "artex-git: %s\n", err.Error())
			return 1
		}
	}
	env := append(gitpolicy.ScrubEnv(os.Environ()), gitpolicy.Env()...)
	env = append(env, "GIT_EXEC_PATH="+gitpolicy.ExecPath)
	argv := append([]string{gitArgv0()}, gitpolicy.SafeArgs(args)...)
	if err := syscall.Exec(gitpolicy.RealGit, argv, env); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 127
	}
	return 0
}

// gitArgv0 keeps git's basename dispatch. The wrapper's own names run as git;
// a helper invoked through a symlink (git-upload-pack) keeps that name.
func gitArgv0() string {
	base := filepath.Base(os.Args[0])
	switch base {
	case "", ".", "artex-git", "git-real":
		return "git"
	default:
		return base
	}
}
