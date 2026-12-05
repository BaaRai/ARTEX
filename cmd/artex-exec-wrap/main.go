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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/config"
)

// Onda 8 (E3): the identity env contract emitted by intercept.IdentityEnvFor
// (names duplicated here to keep the wrap binary dependency-lean).
const (
	envIdentityUserAgent = "ARTEX_IDENTITY_USER_AGENT"
	envIdentityHeaders   = "ARTEX_IDENTITY_HEADERS"
	envIdentityOrigins   = "ARTEX_IDENTITY_ORIGINS"
)

// listFileCap bounds the `-l hosts.txt` heuristic: bigger files contribute
// nothing (the gate stays conservative rather than reading the world).
const listFileCap = 64 * 1024

// binIdentityFlags declares how a known bin takes the engagement face. Flag
// shapes verified against the pinned versions' --help (docs/bin-identity-flags.md).
// Bins absent from this table (curl, bash, subfinder, sqlmap, …) pass through.
type binIdentityFlags struct {
	uaArgs    func(ua string) []string // nil → the UA rides as a -H pair
	headerArg string                   // repeatable header flag ("Name: Value")
}

var binTable = map[string]binIdentityFlags{
	"nuclei": {nil, "-H"},
	"httpx":  {nil, "-H"},
	"katana": {nil, "-H"},
	"ffuf":   {nil, "-H"},
	"dalfox": {func(ua string) []string { return []string{"--user-agent", ua} }, "-H"},
}

// applyBinIdentity rewrites argv so the engine's bins carry the session face
// when the engagement owns the targets: identity env in, argv out. Every
// decision is conservative — unknown bin, empty env, no recognizable URL, any
// out-of-scope URL, oversized/missing list file, or an explicit UA/header the
// caller already passed all yield a byte-identical argv.
func applyBinIdentity(uaEnv, headersB64, originsEnv string, argv []string) []string {
	if len(argv) == 0 || (uaEnv == "" && headersB64 == "" && originsEnv == "") {
		return argv
	}
	flags, ok := binTable[filepath.Base(argv[0])]
	if !ok {
		return argv
	}
	allowed := make(map[string]bool)
	for _, o := range strings.Split(originsEnv, ",") {
		if o = strings.TrimSpace(o); o != "" {
			allowed[o] = true
		}
	}
	if !gateOpen(argv, allowed) {
		return argv
	}
	explicitUA, present := scanExistingHeaders(argv)
	pinned := decodePinnedHeaders(headersB64)

	out := append([]string(nil), argv...)
	add := func(parts ...string) { out = append(out, parts...) }
	if uaEnv != "" && !explicitUA {
		if flags.uaArgs != nil {
			add(flags.uaArgs(uaEnv)...)
		} else {
			add(flags.headerArg, "User-Agent: "+uaEnv)
		}
	}
	names := make([]string, 0, len(pinned))
	for name := range pinned {
		names = append(names, name)
	}
	sort.Strings(names) // deterministic face: one byte-identical argv per identity
	for _, name := range names {
		if strings.EqualFold(name, "User-Agent") || present[strings.ToLower(name)] {
			continue // the UA has its own precedence rule; pinned never overrides
		}
		add(flags.headerArg, name+": "+pinned[name])
	}
	if len(out) == len(argv) {
		return argv
	}
	return out
}

// gateOpen reports whether every URL the argv reveals (inline tokens plus a
// small readable -l list file) belongs to the allowlist. No URL at all, an
// unreadable/oversized file with nothing else, or any out-of-scope URL keeps
// the identity off — the atomicity principle of the wave-4 lane, applied to
// argv where a mid-run shed is impossible.
func gateOpen(argv []string, allowed map[string]bool) bool {
	found := 0
	inScope := 0
	collect := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
			return
		}
		key := config.AssessmentOriginKey(u)
		if key == "" {
			return
		}
		found++
		if allowed[key] {
			inScope++
		}
	}
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if strings.Contains(tok, "://") {
			collect(tok)
			continue
		}
		if (tok == "-l" || tok == "--list") && i+1 < len(argv) {
			i++
			if data, err := os.ReadFile(argv[i]); err == nil && len(data) <= listFileCap {
				linesSkipped := false
				for _, line := range strings.Split(string(data), "\n") {
					line = strings.TrimSpace(line)
					if line == "" || strings.HasPrefix(line, "#") {
						continue
					}
					if !strings.Contains(line, "://") {
						linesSkipped = true
						break
					}
					collect(line)
				}
				_ = linesSkipped
			}
		}
	}
	return found > 0 && found == inScope
}

// scanExistingHeaders finds the UA/header declarations the caller already put
// on the command line: the explicit UA wins over the injected one, and a
// pinned header name the caller carries is never duplicated (set-if-absent).
func scanExistingHeaders(argv []string) (explicitUA bool, present map[string]bool) {
	present = map[string]bool{}
	isHeaderFlag := map[string]bool{"-H": true, "-header": true, "-headers": true, "--headers": true}
	isUAFlag := map[string]bool{"-ua": true, "--user-agent": true}
	for i := 0; i < len(argv); i++ {
		name, val, hasEq := strings.Cut(argv[i], "=")
		_, h := isHeaderFlag[name]
		_, u := isUAFlag[name]
		if !h && !u {
			continue
		}
		v := val
		if !hasEq && i+1 < len(argv) {
			v = argv[i+1]
			i++
		}
		if u {
			explicitUA = true
			continue
		}
		hn, _, _ := strings.Cut(v, ":")
		if hn = strings.TrimSpace(hn); hn != "" {
			low := strings.ToLower(hn)
			present[low] = true
			if low == "user-agent" {
				explicitUA = true // a caller-carried UA header IS the declaration
			}
		}
	}
	return explicitUA, present
}

// decodePinnedHeaders parses the base64url(JSON{name:value}) env payload; a
// malformed payload degrades to headers-only-off (the UA still injects).
func decodePinnedHeaders(b64 string) map[string]string {
	if b64 == "" {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

func main() {
	os.Exit(run())
}

func run() int {
	if len(os.Args) == 2 && os.Args[1] == "--init" {
		return runInit()
	}
	if len(os.Args) == 3 && os.Args[1] == "--kill-uid" {
		uid, err := strconv.Atoi(strings.TrimSpace(os.Args[2]))
		if err != nil || uid <= 0 {
			fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap --kill-uid <uid>")
			return 2
		}
		return killUID(uid)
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
	// Onda 8: give the engine's bins the session face when the engagement owns
	// the targets. Conservative everywhere — see applyBinIdentity.
	argv = applyBinIdentity(
		os.Getenv(envIdentityUserAgent),
		os.Getenv(envIdentityHeaders),
		os.Getenv(envIdentityOrigins),
		argv,
	)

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
		s := string(statRaw)
		rparen := strings.LastIndexByte(s, ')')
		if rparen < 0 || rparen+2 >= len(s) {
			continue
		}
		fields := strings.Fields(s[rparen+2:])
		if len(fields) == 0 || fields[0] == "Z" || fields[0] == "X" {
			continue
		}
		statusRaw, err := os.ReadFile(filepath.Join("/proc", name, "status"))
		if err != nil {
			continue
		}
		matched := false
		for _, line := range strings.Split(string(statusRaw), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				for _, uf := range strings.Fields(line[4:]) {
					if u, err := strconv.Atoi(uf); err == nil && u == targetUID {
						matched = true
						break
					}
				}
				break
			}
		}
		if matched {
			out = append(out, pid)
		}
	}
	return out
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
