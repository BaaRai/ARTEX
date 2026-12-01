//go:build unix

// Command artex-git replaces /usr/bin/git in the worker image.
// Before the real git runs it strips code-executing keys from the repository
// config and disables non-sample hooks, then forces the same keys off on the
// command line so a clone's in-process checkout cannot honor them either.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Autumn-27/artex/gitpolicy"
)

// realGit is a copy of the dispatcher, not the path callers use. Both
// /usr/bin/git and /usr/lib/git-core/git point here, so an absolute path hits
// the wrapper too.
const realGit = "/usr/local/libexec/git-real"

func main() {
	os.Exit(run())
}

func run() int {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "/"
	}
	args := os.Args[1:]
	if gitDir, ok := gitpolicy.FindGitDir(cwd, args); ok {
		removed, hooks, nerr := gitpolicy.NeutralizeDir(gitDir)
		if nerr != nil {
			fmt.Fprintf(os.Stderr, "artex-git: %s\n", nerr.Error())
		} else if len(removed) > 0 || hooks {
			if line := gitpolicy.NewIncident(removed, hooks).Line(); line != "" {
				fmt.Fprintln(os.Stderr, line)
			}
		}
	}
	argv := append([]string{gitArgv0()}, gitpolicy.SafeArgs(args)...)
	if err := syscall.Exec(realGit, argv, os.Environ()); err != nil {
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
