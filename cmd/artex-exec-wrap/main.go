//go:build unix

// Command artex-exec-wrap serves three roles inside artex-worker containers:
//  1. `--init`: runs as PID 1 inside the worker container, reaping all orphaned
//     children (including setsid/nohup/double-fork descendants) on SIGCHLD until
//     SIGTERM/SIGINT.
//  2. `--kill-uid <uid>`: executed as uid 10001 by artex-runner on Kill() (keeps --cap-drop ALL intact without CAP_KILL); scans /proc
//     directly (trusting zero agent-writable state), sends SIGTERM then SIGKILL to
//     every process owned by <uid> other than PID 1 and the killer itself, and
//     exits 0 only when verified zero matching processes remain.
//  3. `<timeout_ms> -- <argv...>`: executes argv directly (zero shell
//     interpolation) in its own process group, enforcing timeout_ms (SIGTERM ->
//     5s -> SIGKILL, exit 124).
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	os.Exit(run())
}

func run() int {
	return runArgs(os.Args[1:])
}

// parseKillUID parses a --kill-uid argument: a positive integer, trimmed.
func parseKillUID(raw string) (int, bool) {
	uid, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || uid <= 0 {
		return 0, false
	}
	return uid, true
}

// parseTimeoutMS parses the timeout_ms argument. An unparseable or
// non-positive value falls back to the 600000ms (10m) default, as before.
func parseTimeoutMS(raw string) int {
	timeoutMS, err := strconv.Atoi(raw)
	if err != nil || timeoutMS <= 0 {
		return 600000
	}
	return timeoutMS
}

func runArgs(args []string) int {
	if len(args) == 1 && args[0] == "--init" {
		return runInit()
	}
	if len(args) == 2 && args[0] == "--kill-uid" {
		uid, ok := parseKillUID(args[1])
		if !ok {
			fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap --kill-uid <uid>")
			return 2
		}
		return killUID(uid)
	}
	if len(args) < 3 || args[1] != "--" {
		fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap <timeout_ms> -- <argv...>")
		return 2
	}
	timeoutMS := parseTimeoutMS(args[0])
	argv := args[2:]

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 127
	}
	pgid := cmd.Process.Pid

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	timer := time.NewTimer(time.Duration(timeoutMS) * time.Millisecond)
	defer timer.Stop()

	select {
	case err := <-waitCh:
		return exitCodeFrom(err)
	case <-timer.C:
		terminateGroup(pgid, waitCh, 5*time.Second)
		return 124
	case <-sigCh:
		terminateGroup(pgid, waitCh, 5*time.Second)
		return 143
	}
}

// runInit runs as PID 1 inside the worker container, reaping any orphaned
// children via Wait4(-1, WNOHANG) so zombies never accumulate or block Kill().
func runInit() int {
	chldCh := make(chan os.Signal, 16)
	termCh := make(chan os.Signal, 2)
	signal.Notify(chldCh, syscall.SIGCHLD)
	signal.Notify(termCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(chldCh)
	defer signal.Stop(termCh)

	reap := func() {
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
		}
	}

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-chldCh:
			reap()
		case <-ticker.C:
			reap()
		case <-termCh:
			reap()
			return 0
		}
	}
}

func terminateGroup(pgid int, waitCh <-chan error, grace time.Duration) {
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	select {
	case <-waitCh:
		return
	case <-time.After(grace):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-waitCh
	}
}

// killUID scans /proc directly (never reading any agent-writable state) and
// terminates every non-zombie process belonging to targetUID except PID 1 and
// os.Getpid(). Sends SIGTERM, polls up to 2s, then loops SIGKILL until verified
// zero matching processes remain (exits 1 if any survive).
func killUID(targetUID int) int {
	self := os.Getpid()
	selfPGID := syscall.Getpgrp()

	pids := findProcessesByUID(targetUID, self)
	if len(pids) == 0 {
		return 0
	}
	for _, pid := range pids {
		if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
		}
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}

	// Poll up to 2s so cooperative processes exit cleanly while hostile trap '' TERM
	// daemons still get SIGKILLed and verified dead well within the 5s SLA.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(findProcessesByUID(targetUID, self)) == 0 {
			return 0
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Escalate to SIGKILL in rounds to defeat fork/respawn loops.
	for round := 0; round < 20; round++ {
		rem := findProcessesByUID(targetUID, self)
		if len(rem) == 0 {
			return 0
		}
		for _, pid := range rem {
			if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(30 * time.Millisecond)
	}

	if rem := findProcessesByUID(targetUID, self); len(rem) > 0 {
		fmt.Fprintf(os.Stderr, "kill-uid %d: surviving pids=%v\n", targetUID, rem)
		return 1
	}
	return 0
}

// findProcessesByUID returns all non-zombie PIDs (excluding PID 1 and excludePID)
// whose /proc/<pid>/status Uid line contains targetUID.
func findProcessesByUID(targetUID, excludePID int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 1 || pid == excludePID {
			continue
		}
		statRaw, err := os.ReadFile(filepath.Join("/proc", name, "stat"))
		if err != nil {
			continue
		}
		if isSkippedProcState(string(statRaw)) {
			continue
		}
		statusRaw, err := os.ReadFile(filepath.Join("/proc", name, "status"))
		if err != nil {
			continue
		}
		if statusUIDMatches(string(statusRaw), targetUID) {
			out = append(out, pid)
		}
	}
	return out
}

// isSkippedProcState reports whether a /proc/<pid>/stat line must be skipped:
// malformed (no closing paren of comm, or nothing after it) or a zombie/dead
// process (state Z or X). The state is the first field after the last ')',
// because comm itself may contain spaces and parentheses.
func isSkippedProcState(stat string) bool {
	rparen := strings.LastIndexByte(stat, ')')
	if rparen < 0 || rparen+2 >= len(stat) {
		return true
	}
	fields := strings.Fields(stat[rparen+2:])
	if len(fields) == 0 {
		return true
	}
	return fields[0] == "Z" || fields[0] == "X"
}

// statusUIDMatches reports whether the first Uid: line of a
// /proc/<pid>/status body contains targetUID in any of its fields
// (real, effective, saved set-user-ID, filesystem). Only the first Uid:
// line is considered, matching the previous inline scan.
func statusUIDMatches(status string, targetUID int) bool {
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "Uid:") {
			for _, uf := range strings.Fields(line[4:]) {
				if u, err := strconv.Atoi(uf); err == nil && u == targetUID {
					return true
				}
			}
			break
		}
	}
	return false
}

func exitCodeFrom(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}
