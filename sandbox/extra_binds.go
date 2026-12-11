package sandbox

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// EnvWorkerExtraBinds lets the operator add read-only bind mounts to every spawned
// worker on top of the default /workspace mount. The value is a comma-separated
// list of Docker bind specs, HOST:CONTAINER[:ro]; HOST and CONTAINER must be
// absolute. Every extra bind is mounted read-only -- the same bind is added to
// EVERY task worker, so a writable one would break cross-task isolation.
//
// EnvWorkerExtraBindRoots is the allowlist that makes the feature safe. Extra
// binds are operator-supplied (an environment variable on the runner), never
// agent-supplied, but a careless entry would still punch a hole in a worker that
// otherwise runs with a read-only rootfs, no-new-privileges and CapDrop ALL. The
// gate is therefore default-deny:
//
//   - the host path must sit under one of the roots named in
//     ARTEX_WORKER_EXTRA_BIND_ROOTS (empty => every extra bind is refused);
//   - each such root must also be identity bind-mounted read-only into the runner
//     (ROOT:ROOT:ro) so the runner can resolve the real source and prove it stays
//     inside the root; a source the runner cannot see is refused (no fallback);
//   - the resolved source may not be a socket/device/named pipe (and, when it is a
//     directory, best effort, may not contain one at any depth), and may not land
//     in the Docker socket, the device and kernel trees, /etc, /root or ARTEX's own
//     data, keys, tasks and audit directories (nor an ancestor of any of these);
//   - the container target must sit strictly under /workspace (the per-task
//     workspace); every other path -- the exec wrap at /usr/local/bin, the
//     read-only rootfs, the kernel trees and the /tmp and /home/exec tmpfs -- is
//     refused, so an extra bind cannot shadow a system path or the entrypoint;
//   - that target is also checked in the task's own workspace each time a worker
//     is created: /workspace is writable by the task, and a symlink planted on
//     the target's path there would make the daemon mount the bind wherever the
//     link points inside the worker (workspaceTargetReason).
//
// Because the leaf is fully symlink-resolved before it is emitted, the daemon has
// no link left to follow at mount time; a source that resolves to a path containing
// ':' is refused, as it could not be written as a HOST:CONTAINER:ro spec. Invalid
// entries -- and any later entry whose container target an earlier one already
// claimed -- are dropped with a log line that names the entry and the reason, so an
// operator mistake is loud and the rest of the list is kept. Only the Docker backend
// honours these vars; the Kubernetes backend ignores them.
const (
	EnvWorkerExtraBinds     = "ARTEX_WORKER_EXTRA_BINDS"
	EnvWorkerExtraBindRoots = "ARTEX_WORKER_EXTRA_BIND_ROOTS"
)

// staticRefusedHostRoots are host subtrees a resolved extra-bind source may never
// land in: the Docker socket (host root through the daemon), device nodes, kernel
// pseudo-filesystems, and the classic credential trees. ARTEX's own runtime
// directories (tasks, audit, data, keys) are added on top at policy-build time, as
// their host paths are only known at runtime. A path overlaps a refused root when
// it equals it, sits under it, or is one of its parents (mounting /var would expose
// /var/lib/docker and /var/run/docker.sock).
var staticRefusedHostRoots = []string{
	"/proc",
	"/sys",
	"/dev",
	"/run",
	"/var/run",
	"/var/lib/docker",
	"/etc",
	"/root",
}

// workerWorkspace is the only container subtree an extra bind may target: the
// per-task /workspace mount. Everything else in the worker is off limits -- the
// exec wrap at /usr/local/bin, the read-only rootfs (/etc, /bin, /usr, /lib, ...),
// the kernel pseudo-filesystems, and the /tmp and /home/exec tmpfs the worker spec
// owns -- so an extra bind can never shadow a system path or the worker's own
// entrypoint. Confining it to /workspace mirrors validate.go, which already pins
// the exec workdir to /workspace.
const workerWorkspace = "/workspace"

// extraBindPolicy is the validated-against state for one spawn: the operator
// allowlist (canonicalized, longest root first), the subset of those roots the
// runner can actually see (identity-mounted into it, root -> in-runner path), and
// the host subtrees a resolved source may never land in.
type extraBindPolicy struct {
	allowRoots         []string
	allowRootsInRunner map[string]string
	refusedHostRoots   []string
}

// workerExtraBinds parses EnvWorkerExtraBinds on each worker spawn and returns the
// normalized, read-only bind specs to append to the HostConfig.Binds of taskID's
// worker. An empty or unset value returns nil before any Docker call.
func (b *DockerBackend) workerExtraBinds(ctx context.Context, taskID string) []string {
	raw := strings.TrimSpace(os.Getenv(EnvWorkerExtraBinds))
	if raw == "" {
		return nil
	}
	specs := filterExtraBinds(splitBindEntries(raw), b.buildExtraBindPolicy(ctx))
	return dropLinkedTargets(specs, b.localTaskDir(taskID))
}

// dropLinkedTargets drops, with a log line, every spec whose container target
// cannot be mounted safely in the workspace the runner sees at taskDir
// (workspaceTargetReason), and returns the rest.
func dropLinkedTargets(specs []string, taskDir string) []string {
	var out []string
	for _, spec := range specs {
		target := strings.Split(strings.TrimSuffix(spec, ":ro"), ":")[1]
		if reason := workspaceTargetReason(taskDir, target); reason != "" {
			log.Printf("[runner] %s container target %s skipped: %s", EnvWorkerExtraBinds, target, reason)
			continue
		}
		out = append(out, spec)
	}
	return out
}

// workspaceTargetReason returns why an extra bind may not be mounted at
// container, a cleaned path strictly under /workspace, in the task whose
// workspace the runner sees at taskDir, or "" when it may.
//
// /workspace is the task's own writable directory and outlives its workers. The
// daemon resolves a bind target inside the new worker's root filesystem and
// follows symlinks there, so a link left in the workspace on the target's path
// (/workspace/kb -> /usr/local/bin) would mount the bind over the path the link
// names, outside /workspace, when the worker is created again. Every existing
// component of the target must therefore be a real directory, and the target
// itself a real directory or file; what does not exist yet is created by the
// daemon and cannot be a link.
//
// The check is made when the worker is created, not at mount time: a writer to
// the same workspace that is still running then (a stdio MCP container of the
// task, a panel file tool) could plant a link between the two.
func workspaceTargetReason(taskDir, container string) string {
	rel, err := filepath.Rel(workerWorkspace, container)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Sprintf("it is not strictly under %s", workerWorkspace)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	cur := taskDir
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			return ""
		}
		if err != nil {
			return fmt.Sprintf("%s cannot be examined in the task workspace", filepath.Join(workerWorkspace, filepath.Join(parts[:i+1]...)))
		}
		at := filepath.Join(workerWorkspace, filepath.Join(parts[:i+1]...))
		switch last := i == len(parts)-1; {
		case fi.Mode()&os.ModeSymlink != 0:
			return fmt.Sprintf("%s is a symlink in the task workspace", at)
		case !last && !fi.IsDir():
			return fmt.Sprintf("%s is not a directory in the task workspace", at)
		case last && !fi.IsDir() && !fi.Mode().IsRegular():
			return fmt.Sprintf("%s is neither a directory nor a regular file in the task workspace", at)
		}
	}
	return ""
}

// splitBindEntries splits the comma-separated env value into trimmed, non-empty
// entries.
func splitBindEntries(raw string) []string {
	var out []string
	for _, e := range strings.Split(raw, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// filterExtraBinds normalizes each entry against the policy, dropping and logging
// the invalid ones and the ones whose container target an earlier entry already
// claimed, and returns the specs to mount.
func filterExtraBinds(entries []string, p extraBindPolicy) []string {
	var out []string
	seenTargets := make(map[string]bool)
	for _, entry := range entries {
		spec, reason := normalizeExtraBind(entry, p)
		if reason != "" {
			log.Printf("[runner] %s=%q skipped: %s", EnvWorkerExtraBinds, entry, reason)
			continue
		}
		// Dedup on the destination, read back from the spec just built
		// (source:container:ro, both colon-free), so the key is always what
		// normalizeExtraBind actually emitted and not a second, independent parse of the
		// raw entry. Two entries with the same destination would both reach
		// HostConfig.Binds; Docker rejects the duplicate and fails the whole worker
		// create, so keep the first and skip any repeat.
		target := strings.Split(strings.TrimSuffix(spec, ":ro"), ":")[1]
		if seenTargets[target] {
			log.Printf("[runner] %s=%q skipped: container target %s already mounted by an earlier entry", EnvWorkerExtraBinds, entry, target)
			continue
		}
		seenTargets[target] = true
		out = append(out, spec)
	}
	return out
}

// parseBindRoots parses EnvWorkerExtraBindRoots into a cleaned, absolute,
// longest-first list of allowlisted host roots. Non-absolute entries and / are
// dropped with a log line.
func parseBindRoots(raw string) []string {
	var roots []string
	for _, r := range strings.Split(raw, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		c := filepath.Clean(r)
		if !filepath.IsAbs(c) || c == "/" {
			log.Printf("[runner] %s entry %q skipped: want an absolute path other than /", EnvWorkerExtraBindRoots, r)
			continue
		}
		roots = append(roots, c)
	}
	// Longest first, so the most specific allowlisted root matches when they nest.
	sort.Slice(roots, func(i, j int) bool { return len(roots[i]) > len(roots[j]) })
	return roots
}

// normalizeExtraBind validates one HOST:CONTAINER[:ro] spec against the policy. On
// success it returns the canonical spec to mount -- the symlink-resolved host
// source, the cleaned container path, and an explicit ro mode -- and an empty
// reason. Otherwise it returns an empty spec and a short reason.
func normalizeExtraBind(entry string, p extraBindPolicy) (spec, reason string) {
	parts := strings.Split(entry, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return "", "want HOST:CONTAINER[:ro]"
	}
	if len(parts) == 3 {
		switch parts[2] {
		case "ro":
		case "rw":
			return "", "writable (:rw) extra binds are not allowed; they are shared across all task workers -- mount read-only"
		default:
			return "", fmt.Sprintf("mode %q must be ro", parts[2])
		}
	}

	host := filepath.Clean(parts[0])
	container := filepath.Clean(parts[1])

	if !filepath.IsAbs(host) || !filepath.IsAbs(container) {
		return "", "host and container paths must be absolute"
	}
	if host == "/" || container == "/" {
		return "", "mounting / is not allowed"
	}

	// Container target: an extra bind may only land strictly under the per-task
	// /workspace mount. Refuse /workspace itself (it would shadow the whole task
	// workspace) and anything outside it (system paths, the exec wrap, the tmpfs
	// mounts, /).
	if container == workerWorkspace || !bindWithin(workerWorkspace, container) {
		return "", fmt.Sprintf("container path %s must sit strictly under %s", container, workerWorkspace)
	}

	// Cheap name check before touching the filesystem.
	if socketByName(host) {
		return "", fmt.Sprintf("host path %s looks like a socket", host)
	}

	// Default-deny: the source must sit under an allowlisted root.
	root, ok := underAllowRoot(host, p.allowRoots)
	if !ok {
		return "", fmt.Sprintf("host path %s is outside every allowlisted root (%s)", host, EnvWorkerExtraBindRoots)
	}
	// The root must be visible to the runner, or we cannot resolve its symlinks.
	inRunnerRoot, ok := p.allowRootsInRunner[root]
	if !ok {
		return "", fmt.Sprintf("allowlisted root %s is not identity-mounted into the runner; cannot resolve its symlinks (add %s:%s:ro to the runner service)", root, root, root)
	}

	// Resolve the real source inside the runner and prove it stays in the root.
	rel, err := filepath.Rel(root, host)
	if err != nil {
		return "", fmt.Sprintf("host path %s is not under %s", host, root)
	}
	realSource, err := filepath.EvalSymlinks(filepath.Join(inRunnerRoot, rel))
	if err != nil {
		return "", fmt.Sprintf("host path %s cannot be resolved inside the runner (does it exist under the mounted root?)", host)
	}
	realRoot, err := filepath.EvalSymlinks(inRunnerRoot)
	if err != nil {
		return "", fmt.Sprintf("allowlisted root %s cannot be resolved inside the runner", root)
	}
	if !bindWithin(realRoot, realSource) {
		return "", fmt.Sprintf("host path %s resolves to %s which escapes allowlisted root %s", host, realSource, root)
	}

	// Defence in depth on the resolved path: never a refused subtree (nor an
	// ancestor of one), never a socket/device/named pipe.
	if rr, ok := pathOverlaps(realSource, p.refusedHostRoots); ok {
		return "", fmt.Sprintf("host path %s resolves into the protected area %s", host, rr)
	}
	fi, err := os.Lstat(realSource)
	if err != nil {
		return "", fmt.Sprintf("host path %s cannot be examined inside the runner", host)
	}
	if r := unsafeFileModeReason(fi.Mode()); r != "" {
		return "", r
	}
	// The mode check above only sees the top-level source. A directory is mounted
	// whole, so walk it for a socket/device/named pipe hidden inside (dirHoldsUnsafeInode).
	// The scan is point-in-time over a live mount: it cannot catch an inode created
	// after it, so the operator must still name only trees that hold none, and keep
	// them modest, as the walk runs on each worker creation.
	if fi.IsDir() {
		if r := dirHoldsUnsafeInode(realSource); r != "" {
			return "", r
		}
	}
	// A ':' in the resolved source (reachable via a symlink whose target holds one)
	// would make the HOST:CONTAINER:ro spec parse as extra fields, and Docker rejects
	// the whole bind list. Refuse it rather than emit a spec Docker cannot use.
	if strings.ContainsRune(realSource, ':') {
		return "", fmt.Sprintf("host path %s resolves to %s, which contains ':' and cannot be expressed as a bind spec", host, realSource)
	}

	return realSource + ":" + container + ":ro", ""
}

// bindWithin reports whether p is equal to or strictly beneath root. Both are
// cleaned; it mirrors the unexported server.isWithinRoot for bind sources (NUL and
// volume-prefix handling are not needed for operator-supplied absolute roots).
func bindWithin(root, p string) bool {
	root = filepath.Clean(root)
	p = filepath.Clean(p)
	if p == root {
		return true
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// underAllowRoot returns the first (longest) allow root that contains host.
func underAllowRoot(host string, roots []string) (string, bool) {
	for _, r := range roots {
		if bindWithin(r, host) {
			return r, true
		}
	}
	return "", false
}

// pathOverlaps returns the first root in roots that p overlaps -- equals, sits
// under, or is a parent of -- and whether any did. The parent case keeps an
// ancestor of a refused host root refused, so mounting /var to reach
// /var/lib/docker or /var/run/docker.sock is caught too.
func pathOverlaps(p string, roots []string) (string, bool) {
	p = filepath.Clean(p)
	for _, root := range roots {
		if bindWithin(root, p) || bindWithin(p, root) {
			return root, true
		}
	}
	return "", false
}

// socketByName refuses a host path that looks like a socket by name, matched
// case-insensitively and covering both .sock and .socket.
func socketByName(host string) bool {
	base := strings.ToLower(filepath.Base(host))
	return strings.HasSuffix(base, ".sock") || strings.HasSuffix(base, ".socket")
}

// unsafeFileModeReason refuses a bind whose resolved host path is a symlink,
// socket, device or named pipe; only a regular file or a directory may be mounted.
func unsafeFileModeReason(m os.FileMode) string {
	switch {
	case m&os.ModeSymlink != 0:
		return "host path is a symlink"
	case m&os.ModeSocket != 0:
		return "host path is a socket"
	case m&os.ModeDevice != 0:
		return "host path is a device"
	case m&os.ModeNamedPipe != 0:
		return "host path is a named pipe"
	}
	return ""
}

// dirHoldsUnsafeInode best-effort walks dir and returns a non-empty reason if any
// descendant is a socket, device or named pipe: a read-only bind does not stop
// connect() on a socket inode, so such a file inside a mounted directory would still
// be reachable from the worker. It fails closed -- a subtree it cannot read is
// treated as unsafe -- and does not follow symlinks (WalkDir reports them without
// descending), so an in-tree symlink resolves inside the worker's own read-only
// mount, not to a host inode.
func dirHoldsUnsafeInode(dir string) string {
	var reason string
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			reason = fmt.Sprintf("host directory %s cannot be fully examined (at %s), so it may hide a socket/device/named pipe", dir, path)
			return filepath.SkipAll
		}
		if d.Type()&(os.ModeSocket|os.ModeDevice|os.ModeNamedPipe) != 0 {
			reason = fmt.Sprintf("host directory %s contains %s, a socket/device/named pipe a read-only bind would still expose", dir, path)
			return filepath.SkipAll
		}
		return nil
	})
	return reason
}
