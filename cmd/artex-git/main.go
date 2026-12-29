//go:build unix

// Command artex-git replaces /usr/bin/git and /usr/lib/git-core/git in the
// worker image. Before the real dispatcher runs it strips code-executing keys
// from the repository config and disables non-sample hooks, then forces the
// same keys off on the command line so a later -c cannot turn them back on.
package main

import (
	"fmt"
	"io"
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
	if err := neutralizeGitDirs(gitDirs, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "artex-git: %s\n", err.Error())
		return 1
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

// neutralizeGitDirs writes only a fixed diagnostic for the local safety action.
// The runner trusts the separate supervisor response for structured incidents.
func neutralizeGitDirs(gitDirs []string, stderr io.Writer) error {
	for _, gitDir := range gitDirs {
		removed, hooks, err := gitpolicy.NeutralizeDir(gitDir)
		if len(removed) > 0 || hooks {
			fmt.Fprintln(stderr, gitpolicy.IncidentDiagnostic)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
