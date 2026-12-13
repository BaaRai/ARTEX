package server

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Agent process privilege. The server keeps running as its own identity
// (uid 10000 in the Docker image, root in a rootful dev run) with the
// capabilities the drop needs, and every process the agent can start
// (Bash, the interactive shell, custom tools, stdio MCP servers) runs as
// the executor identity below instead. Without this a prompt-injected
// command runs with the server's rights in the same container: it reads
// /app/keys, the config file and /proc/<server-pid>/environ.
//
// The drop is applied to the child, never to the server: SysProcAttr.Credential for
// the processes ARTEX starts itself, and for the processes the Norma library starts
// (Bash, shell, MCP stdio) a shim in the same binary that drops and then execs the
// real program. See execpriv_unix.go.

// Default executor identity. It is a numeric id, not a system account: the kernel
// accepts any uid. Override it with -exec-uid and -exec-gid.
const (
	DefaultExecUID = 10001
	DefaultExecGID = 10001
)

// execDropArg is the argv marker of the MCP drop shim:
// artex __artex-exec-drop <uid> <gid> -- <command> <args...>.
const execDropArg = "__artex-exec-drop"

// ExecPrivilege is the identity agent processes run under. The zero value is
// disabled: children keep the server's identity, which is the state before this
// change and is logged as such.
type ExecPrivilege struct {
	Enabled bool
	UID     uint32
	GID     uint32
	// ScriptDir is where custom-tool scripts are written for the executor to run.
	// PrepareExecPrivilege creates it and sets it: root-owned, outside the workspace
	// tree the executor can write.
	ScriptDir string
}

// ResolveExecPrivilege turns the -exec-uid and -exec-gid options into an
// ExecPrivilege. A negative uid disables the drop explicitly. explicit reports
// whether the operator set either option: an explicit drop that cannot be applied
// is an error (fail closed), while the default degrades to a single log line.
func ResolveExecPrivilege(uid, gid int, explicit bool) (ExecPrivilege, error) {
	if uid < 0 {
		logExecOnce("[exec] agent processes keep the server's identity (-exec-uid=%d): no privilege drop", uid)
		return ExecPrivilege{}, nil
	}
	if uid == 0 || gid <= 0 || uid > 1<<31-1 || gid > 1<<31-1 {
		return ExecPrivilege{}, fmt.Errorf("-exec-uid and -exec-gid must name an unprivileged id (got uid %d, gid %d; 0 is root)", uid, gid)
	}
	p := ExecPrivilege{Enabled: true, UID: uint32(uid), GID: uint32(gid)}
	if !execPrivilegeSupported() {
		return p.unavailable(explicit, "the privilege drop is not supported on this platform")
	}
	if why := execDropBlocked(os.Geteuid(), effectiveCapEff(), p.UID); why != "" {
		return p.unavailable(explicit, why)
	}
	return p, nil
}

// Linux capability numbers the privilege drop needs in the effective set.
const (
	capChown  = 0
	capSetgid = 6
	capSetuid = 7
)

// parseCapEff extracts the CapEff mask from /proc/self/status content.
func parseCapEff(status string) (uint64, bool) {
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
			return v, err == nil
		}
	}
	return 0, false
}

// missingDropCaps names the drop capabilities absent from eff.
func missingDropCaps(eff uint64) []string {
	var missing []string
	for _, c := range []struct {
		n    uint
		name string
	}{{capChown, "CAP_CHOWN"}, {capSetgid, "CAP_SETGID"}, {capSetuid, "CAP_SETUID"}} {
		if eff&(1<<c.n) == 0 {
			missing = append(missing, c.name)
		}
	}
	return missing
}

// execDropBlocked reports why the server (running at euid with effective
// capabilities eff) cannot start agent processes as execUID, or "" when it
// can. Root needs no checks beyond a distinct executor uid. A non-root
// server — the container image runs as uid 10000 — needs CAP_CHOWN,
// CAP_SETGID and CAP_SETUID effective (granted via file capabilities on
// the binary within the container bounding set); without them the drop
// is unavailable and callers fail closed or degrade loudly. The executor
// uid equalling the server uid can never isolate anything.
func execDropBlocked(euid int, eff uint64, execUID uint32) string {
	if execUID == 0 {
		return "the executor uid 0 is root: agent processes must never run as root"
	}
	if euid >= 0 && uint32(euid) == execUID {
		return fmt.Sprintf("the executor uid %d is the server's own uid, so agent processes cannot be isolated from it", execUID)
	}
	if euid == 0 {
		return ""
	}
	if missing := missingDropCaps(eff); len(missing) > 0 {
		return fmt.Sprintf("the server is not root (euid %d) and lacks %s in its effective capabilities, so it cannot start agent processes as another user (grant them via file capabilities on the binary plus the container bounding set)", euid, strings.Join(missing, ", "))
	}
	return ""
}

// unavailable answers a drop that cannot be applied: an error when the operator asked
// for it, otherwise a disabled privilege with one log line that says so.
func (p ExecPrivilege) unavailable(explicit bool, why string) (ExecPrivilege, error) {
	if explicit {
		return ExecPrivilege{}, fmt.Errorf("agent process isolation cannot be applied: %s", why)
	}
	logExecOnce("[exec] same-uid isolation unavailable: %s; agent processes run with the server's identity", why)
	return ExecPrivilege{}, nil
}

var execLogOnce sync.Map

// logExecOnce logs a message once per distinct text for the life of the process.
func logExecOnce(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if _, loaded := execLogOnce.LoadOrStore(msg, true); !loaded {
		log.Print(msg)
	}
}

// execIDString renders an executor id for the environment and the shim arguments.
func execIDString(id uint32) string { return strconv.FormatUint(uint64(id), 10) }

// WithSharedBrowser turns the shared browser on or off (sharedbrowser.go). Off
// keeps the previous behavior: each agent run's browser MCP launches its own
// private headless browser.
// DefaultSharedBrowserLockTimeout is the default expiry for an idle operator
// take-over lock or an ask_operator browser hold.
const DefaultSharedBrowserLockTimeout = 15 * time.Minute

func WithSharedBrowser(on bool) Option {
	return func(s *Server) { s.sharedBrowserOn = on }
}

// WithSharedBrowserLockTimeout configures how long an idle operator take-over
// lock or ask_operator hold keeps the shared browser before expiring.
func WithSharedBrowserLockTimeout(d time.Duration) Option {
	return func(s *Server) {
		if d > 0 {
			s.sharedBrowserLockTimeout = d
		}
	}
}

// WithExecPrivilege sets the identity agent processes run under. The binary passes the
// result of ResolveExecPrivilege; tests and other callers keep the zero value.
func WithExecPrivilege(p ExecPrivilege) Option {
	return func(s *Server) { s.execPriv = p }
}

// execDropCommand returns the command line that runs command as the executor
// identity. The MCP stdio client starts its command with exec.Command and offers no
// credential, so the command becomes the server binary in drop mode (RunExecShim).
func execDropCommand(p ExecPrivilege, command string, args []string) (string, []string, error) {
	if !p.Enabled {
		return command, args, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", nil, fmt.Errorf("locate the server binary for the privilege drop: %w", err)
	}
	out := []string{execDropArg, execIDString(p.UID), execIDString(p.GID), "--", command}
	return self, append(out, args...), nil
}
