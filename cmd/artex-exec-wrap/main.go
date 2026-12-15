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
	if len(os.Args) == 2 && os.Args[1] == "--init" {
		return runInit()
	}
	if len(os.Args) == 3 && os.Args[1] == "--kill-uid" {
		uid, err := strconv.Atoi(strings.TrimSpace(os.Args[2]))
		if err != nil || uid <= 0 || uid != os.Geteuid() {
			fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap --kill-uid <uid>")
			return 2
		}
		if err := killUID(uid); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if len(os.Args) < 4 || os.Args[2] != "--" {
		fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap <timeout_ms> -- <argv...>")
		return 2
	}
	timeoutMS, err := strconv.Atoi(os.Args[1])
	if err != nil || timeoutMS <= 0 {
		timeoutMS = 600000
	}
	argv := os.Args[3:]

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
func killUID(targetUID int) error {
	self := os.Getpid()
	selfPGID := syscall.Getpgrp()

	pids, err := findProcessesByUID("/proc", targetUID, self)
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return nil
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
		rem, err := findProcessesByUID("/proc", targetUID, self)
		if err != nil {
			return err
		}
		if len(rem) == 0 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Escalate to SIGKILL in rounds to defeat fork/respawn loops.
	for round := 0; round < 20; round++ {
		rem, err := findProcessesByUID("/proc", targetUID, self)
		if err != nil {
			return err
		}
		if len(rem) == 0 {
			return nil
		}
		for _, pid := range rem {
			if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(30 * time.Millisecond)
	}

	rem, err := findProcessesByUID("/proc", targetUID, self)
	if err != nil {
		return err
	}
	if len(rem) > 0 {
		return fmt.Errorf("kill-uid %d: surviving pids=%v", targetUID, rem)
	}
	return nil
}

// findProcessesByUID returns all non-zombie PIDs (excluding PID 1 and excludePID)
// whose /proc/<pid>/status Uid line contains targetUID.
func findProcessesByUID(procDir string, targetUID, excludePID int) ([]int, error) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == excludePID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procDir, e.Name(), "status"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var state string
		var uids []string
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(line, "State:"); ok {
				state = strings.TrimSpace(value)
			}
			if value, ok := strings.CutPrefix(line, "Uid:"); ok {
				uids = strings.Fields(value)
			}
		}
		if state == "" || len(uids) != 4 {
			return nil, fmt.Errorf("incomplete process status for pid %d", pid)
		}
		matched := false
		for _, value := range uids {
			uid, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid uid for pid %d: %w", pid, err)
			}
			if uid == uint64(targetUID) {
				matched = true
			}
		}
		if matched && state[0] != 'Z' && state[0] != 'X' {
			out = append(out, pid)
		}
	}
	return out, nil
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
