package sandbox

import (
	"fmt"
	"log"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/landlock"
)

// Landlock policy modes handed to artex-exec-wrap by the runner.
const (
	// LandlockEnforce confines worker commands with landlock.WorkerPolicy and
	// degrades to running them unconfined (with a warning on stderr) where the
	// kernel or runtime cannot enforce it. The default: an older host keeps
	// working, and the degradation is visible in the task log.
	LandlockEnforce = "enforce"
	// LandlockRequired is the strict variant: a command that cannot be confined
	// fails closed with exit 126 and a clear message instead of running.
	// ABI 1 and 2 qualify. File truncation control requires ABI 3 or newer.
	LandlockRequired = "required"
	// LandlockOff runs worker commands without the policy.
	LandlockOff = "off"
)

// ParseLandlockMode validates ARTEX_LANDLOCK. Empty means enforce.
func ParseLandlockMode(raw string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(raw)); mode {
	case "", LandlockEnforce:
		return LandlockEnforce, nil
	case LandlockRequired:
		return LandlockRequired, nil
	case LandlockOff:
		return LandlockOff, nil
	default:
		return "", fmt.Errorf("invalid %s=%q (want %q, %q or %q)", EnvLandlockMode, raw, LandlockEnforce, LandlockRequired, LandlockOff)
	}
}

// ParseWorkerExecDir validates ARTEX_WORKER_EXEC_DIR. Empty means none.
func ParseWorkerExecDir(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	dir, err := landlock.ValidateExecDir(raw)
	if err != nil {
		return "", fmt.Errorf("invalid %s=%q: %w", EnvWorkerExecDir, raw, err)
	}
	return dir, nil
}

// landlockActive reports whether a result was produced under the policy. Both
// enforcing modes set it; "" (a container that is not a worker, or a caller
// that predates the policy) and off do not.
func landlockActive(mode string) bool {
	return mode == LandlockEnforce || mode == LandlockRequired
}

// landlockExecFlag is the flag artex-exec-wrap reads before the timeout and the
// argv. The wrapper applies the policy to its own lockdown stage, so the value
// is only read by the runner-built command line and cannot be used to widen an
// existing domain.
func landlockExecFlag(mode string) string {
	if mode == "" {
		mode = LandlockEnforce
	}
	return "--landlock=" + mode
}

// workerPolicy is the filesystem policy of a container: the one place that turns the
// runner's configuration into wrapper flags and into the marker on a worker. The
// zero value is a container without a policy (MCP).
type workerPolicy struct {
	mode string
	// execDir is ARTEX_WORKER_EXEC_DIR; it has no meaning without an active mode.
	execDir string
}

// flags renders the policy and the task's approved grants for artex-exec-wrap. The
// zero value renders nothing, which is what an administrator's MCP image, built
// against an older wrapper, keeps working with.
func (p workerPolicy) flags(grants []PathGrant) []string {
	if p.mode == "" {
		return nil
	}
	out := []string{landlockExecFlag(p.mode)}
	if p.execDir != "" && landlockActive(p.mode) {
		out = append(out, "--allow-exec="+p.execDir)
		grants = slices.DeleteFunc(slices.Clone(grants), p.conflicts)
	}
	return append(out, pathGrantArgs(grants)...)
}

// conflicts reports a write grant that overlaps the exec directory. The wrapper
// refuses to run a command with one, because the rights would add up to write and
// execute. An approval, which can be automatic, must not stop every command of the
// task, so the runner leaves the grant out: the write stays denied.
func (p workerPolicy) conflicts(g PathGrant) bool {
	if g.Access != PathGrantWrite || !landlock.ExecDirOverlaps(p.execDir, g.Path) {
		return false
	}
	log.Printf("[runner] ignoring the write grant on %q: it overlaps %s=%s", g.Path, EnvWorkerExecDir, p.execDir)
	return true
}

// marker is recorded on a worker (LabelLandlock, AnnotationLandlock). A worker with
// another marker was created under another policy and is replaced. The exec
// directory is part of the one marker, so a runner that predates it also replaces a
// worker that has the extra rights.
func (p workerPolicy) marker() string {
	if p.execDir != "" && landlockActive(p.mode) {
		return p.mode + ";exec=" + p.execDir
	}
	return p.mode
}

// policyDenialRE matches what the kernel, a shell or a language runtime prints
// when a filesystem operation is refused. The hint is only appended to a failed
// command whose output contains one of these, so a successful command and an
// unrelated failure are never annotated.
var policyDenialRE = regexp.MustCompile(`(?i)(permission denied|operation not permitted|read-only file system|\bEACCES\b|\bEPERM\b|\bEROFS\b)`)

// renameDenialRE matches the ABI 1 reparenting refusal.
var renameDenialRE = regexp.MustCompile(`(?i)(invalid cross-device link|\bEXDEV\b|cross-device link)`)

// LandlockDenialHint describes the boundary in one line so the agent (and the
// operator reading the task log) can change the command instead of retrying it.
func LandlockDenialHint() string {
	writable := strings.Join(landlock.WorkerWritableDirs(), ", ")
	return "[sandbox] if this was a local filesystem operation, the worker filesystem policy may have denied it: " +
		"writes are allowed only in " + writable +
		", reads only from the image's system paths plus those directories, and execution only from the image toolchain " +
		"and the agent's own directories. Retrying the same command cannot widen that; change it to work inside /workspace."
}

// LandlockRenameHint explains the one denial that does not look like a
// permission error: on Landlock ABI 1 (Linux 5.13-5.18) the kernel refuses to
// move or link a file between two directories with EXDEV ("Invalid cross-device
// link"), because the REFER right that would allow it does not exist yet. Tools
// that stage a file and rename it into place hit this.
func LandlockRenameHint() string {
	return "[sandbox] if a rename or link between directories failed with 'Invalid cross-device link' (EXDEV), " +
		"the worker filesystem policy may be one explanation: a kernel whose Landlock ABI is below 2 has no REFER right " +
		"(Linux before 5.19), and a rename across filesystems fails the same way. " +
		"Write the file directly at its destination, or copy and remove it, instead of renaming across directories."
}

// ApplyLandlockHint appends the policy boundary to a failed result that carries
// a permission error. The exit code is unchanged: this is a hint for the
// existing fail-and-retry loop, not a new retry mechanism. A truncated stream
// is left alone: its tail, and the error that would identify it, may be gone.
func ApplyLandlockHint(res ExecResponse, mode string) ExecResponse {
	if !landlockActive(mode) || res.ExitCode == 0 || res.TimedOut || res.Truncated {
		return res
	}
	// The wrapper says so when it could not apply the policy and ran the
	// command unconfined, or when it refused to run it at all; a hint about
	// changing the command's filesystem operations would then be wrong.
	if strings.Contains(res.Stderr, landlock.DegradedNotice) || strings.Contains(res.Stderr, landlock.RefusedNotice) {
		return res
	}
	output := res.Stdout + "\n" + res.Stderr
	var hint string
	switch {
	case policyDenialRE.MatchString(output):
		hint = LandlockDenialHint()
	case renameDenialRE.MatchString(output):
		hint = LandlockRenameHint()
	default:
		return res
	}
	if strings.Contains(res.Stderr, hint) {
		return res
	}
	stderr := strings.TrimRight(res.Stderr, "\n")
	if stderr != "" {
		stderr += "\n"
	}
	if len(stderr)+len(hint) > MaxOutputBytes {
		// Keep the declared per-stream cap: the hint is advice, the command's
		// own output is not ours to drop.
		return res
	}
	res.Stderr = stderr + hint
	return res
}
