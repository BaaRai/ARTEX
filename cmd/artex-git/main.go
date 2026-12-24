//go:build unix

// Command artex-git replaces /usr/bin/git and /usr/lib/git-core/git in the
// worker image. Before the real dispatcher runs it strips code-executing keys
// from the repository config and disables non-sample hooks, then forces the
// same keys off on the command line so a later -c cannot turn them back on.
package main

import (
	"fmt"
	"os"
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
	if helper := gitpolicy.HelperSubcommand(os.Args[0]); helper != "" {
		args = append([]string{helper}, args...)
	}
	gitDirs, err := gitpolicy.DiscoverGitDirs(cwd, args, os.Environ())
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-git: %s\n", err.Error())
		return 1
	}
	for _, gitDir := range gitDirs {
		removed, hooks, nerr := gitpolicy.NeutralizeDir(gitDir)
		// Keep the marker as a diagnostic. The runner records incidents only
		// from the supervisor's separate structured preflight response.
		if len(removed) > 0 || hooks {
			if line := gitpolicy.NewIncident(removed, hooks).Line(); line != "" {
				fmt.Fprintln(os.Stderr, line)
			}
		}
		if nerr != nil {
			fmt.Fprintf(os.Stderr, "artex-git: %s\n", nerr.Error())
			return 1
		}
	}
	env := append(gitpolicy.ScrubEnv(os.Environ()), gitpolicy.Env()...)
	env = append(env, "GIT_EXEC_PATH="+gitpolicy.ExecPath)
	argv := append([]string{"git"}, gitpolicy.SafeArgs(args)...)
	if err := syscall.Exec(gitpolicy.RealGit, argv, env); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 127
	}
	return 0
}
