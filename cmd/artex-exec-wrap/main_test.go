//go:build unix

package main

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// parseTimeoutMS: only a positive integer is honoured; anything else
// (including surrounding spaces, which Atoi rejects) gets the 600000 default.
func TestParseTimeoutMS(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"1", 1},
		{"50", 50},
		{"600000", 600000},
		{"0", 600000},
		{"-5", 600000},
		{"", 600000},
		{"abc", 600000},
		{" 100", 600000},
		{"100 ", 600000},
		{"1.5", 600000},
		{"99999999999999999999", 600000},
	} {
		if got := parseTimeoutMS(tc.raw); got != tc.want {
			t.Errorf("parseTimeoutMS(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestParseKillUID(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
		ok   bool
	}{
		{"10001", 10001, true},
		{" 10001 ", 10001, true}, // the --kill-uid path trims before Atoi
		{"1", 1, true},
		{"0", 0, false},
		{"-1", 0, false},
		{"", 0, false},
		{"abc", 0, false},
		{"1.0", 0, false},
		{"99999999999999999999", 0, false},
	} {
		got, ok := parseKillUID(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseKillUID(%q) = %d, %v; want %d, %v", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestExitCodeFrom(t *testing.T) {
	if got := exitCodeFrom(nil); got != 0 {
		t.Fatalf("exitCodeFrom(nil) = %d, want 0", got)
	}
	if got := exitCodeFrom(errors.New("boom")); got != 1 {
		t.Fatalf("exitCodeFrom(generic error) = %d, want 1", got)
	}
	falsePath, err := exec.LookPath("false")
	if err != nil {
		t.Skipf("no false binary on PATH: %v", err)
	}
	err = exec.Command(falsePath).Run()
	if got := exitCodeFrom(err); got != 1 {
		t.Fatalf("exitCodeFrom(false exit) = %d (err=%v), want 1", got, err)
	}
}

// Every malformed invocation is usage (exit 2) and must not exec anything.
// "--init" alone is deliberately excluded: it would run the PID-1 reaper.
func TestRunArgsUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{},
		{"--init", "extra"},
		{"--kill-uid"},
		{"--kill-uid", "0"},
		{"--kill-uid", "-3"},
		{"--kill-uid", "abc"},
		{"--kill-uid", "10001", "extra"},
		{"1000"},
		{"1000", "true"},
		{"1000", "--"},
		{"1000", "x", "true"},
		{"--", "true"},
	} {
		if got := runArgs(args); got != 2 {
			t.Errorf("runArgs(%v) = %d, want usage exit 2", args, got)
		}
	}
}

// The child runs directly (no shell interpolation by the wrap), its exit
// code propagates, and a start failure is 127.
func TestRunArgsExecutesChild(t *testing.T) {
	for _, name := range []string{"true", "false", "sh"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("no %s binary on PATH: %v", name, err)
		}
	}
	if got := runArgs([]string{"600000", "--", "true"}); got != 0 {
		t.Fatalf("true child: exit %d, want 0", got)
	}
	if got := runArgs([]string{"600000", "--", "false"}); got != 1 {
		t.Fatalf("false child: exit %d, want 1", got)
	}
	// "$1" must reach sh literally as $HOME (exec argv, zero interpolation).
	script := `if [ "$1" = '$HOME' ]; then exit 3; fi; exit 4`
	if got := runArgs([]string{"600000", "--", "sh", "-c", script, "_", "$HOME"}); got != 3 {
		t.Fatalf("literal $HOME argv: exit %d, want 3", got)
	}
	if got := runArgs([]string{"600000", "--", "artex-no-such-binary-xyz"}); got != 127 {
		t.Fatalf("missing binary: exit %d, want 127", got)
	}
}

func TestRunArgsTimeout(t *testing.T) {
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skipf("no sleep binary on PATH: %v", err)
	}
	start := time.Now()
	if got := runArgs([]string{"50", "--", sleepPath, "5"}); got != 124 {
		t.Fatalf("timed-out child: exit %d, want 124", got)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("timeout path took %v; SIGTERM grace must end it promptly", d)
	}
}

func TestIsSkippedProcState(t *testing.T) {
	for _, tc := range []struct {
		stat string
		want bool
	}{
		{"123 (sleep) S 1 100 100 0", false},
		{"123 (sleep) R 1 100 100 0", false},
		{"123 (sleep) Z 1 100 100 0", true},
		{"123 (sleep) X 1 100 100 0", true},
		{"123 (my proc (v2)) S 1 100 100 0", false}, // comm may hold spaces/parens
		{"123 (my proc (v2)) Z 1 100 100 0", true},
		{"", true},
		{"no parens at all", true},
		{"123 (sleep)", true},  // nothing after ')'
		{"123 (sleep) ", true}, // nothing after ') '
		{"123 (sleep)  ", true},
	} {
		if got := isSkippedProcState(tc.stat); got != tc.want {
			t.Errorf("isSkippedProcState(%q) = %v, want %v", tc.stat, got, tc.want)
		}
	}
}

func TestStatusUIDMatches(t *testing.T) {
	status := "Name:\tfake\nUid:\t10001\t10001\t10001\t10001\nGid:\t10001\n"
	if !statusUIDMatches(status, 10001) {
		t.Error("Uid line containing 10001 must match")
	}
	if statusUIDMatches(status, 0) {
		t.Error("Uid line without 0 must not match 0")
	}
	// Any field matches (real/effective/saved/fs), as the inline scan did.
	if !statusUIDMatches("Uid:\t0\t10001\t0\t0\n", 10001) {
		t.Error("effective-uid field must match")
	}
	// Only the first Uid line is considered.
	if statusUIDMatches("Uid:\t0\t0\nUid:\t10001\n", 10001) {
		t.Error("second Uid line must be ignored (scan breaks at the first)")
	}
	if statusUIDMatches("Name:\tfake\nGid:\t10001\n", 10001) {
		t.Error("no Uid line must not match")
	}
	if statusUIDMatches("Uid:\tnotanumber\t\n", 10001) {
		t.Error("non-numeric Uid fields must not match")
	}
	if !statusUIDMatches("Uid:10001\n", 10001) {
		t.Error("Uid: without a tab must still match (Fields on line[4:])")
	}
}

// Unprivileged /proc scan: the caller and PID 1 are always excluded, and
// a uid no process can have matches nothing.
func TestFindProcessesByUIDExcludesSelfAndInit(t *testing.T) {
	self := os.Getpid()
	got := findProcessesByUID(os.Getuid(), self)
	if slices.Contains(got, self) {
		t.Fatalf("findProcessesByUID included self (%d): %v", self, got)
	}
	if slices.Contains(got, 1) {
		t.Fatalf("findProcessesByUID included PID 1: %v", got)
	}
	if got := findProcessesByUID(-1, self); len(got) != 0 {
		t.Fatalf("findProcessesByUID(-1) = %v, want empty", got)
	}
}
