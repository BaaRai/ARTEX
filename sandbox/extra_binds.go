package sandbox

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// EnvWorkerExtraBinds lets the operator add bind mounts to every spawned worker
// on top of the default /workspace mount. The value is a comma-separated list of
// Docker bind specs, HOST:CONTAINER[:ro|rw]; HOST and CONTAINER must be absolute.
// The mount is read-only unless the spec ends in :rw.
//
// These binds are operator-supplied (an environment variable on the runner), never
// agent-supplied, but a careless entry would still punch a hole in a worker that
// otherwise runs with a read-only rootfs, no-new-privileges and CapDrop ALL. So an
// entry is dropped, with a log line, when it would hand the worker something
// dangerous: a path that looks like a socket, a path that overlaps the Docker
// socket or the device and kernel trees, a non-absolute path, / itself, or one of
// the three container paths the worker spec already owns.
//
// Only the Docker backend honours this var; the Kubernetes backend ignores it.
const EnvWorkerExtraBinds = "ARTEX_WORKER_EXTRA_BINDS"

// dangerousHostRoots are host subtrees an extra bind may never reach: they hold the
// Docker socket (host root through the daemon), device nodes and kernel
// pseudo-filesystems. A bind is refused when its host path overlaps one of these --
// equals it, sits under it, or is one of its parents (mounting /var would expose
// /var/lib/docker, and /var/run/docker.sock where /var/run is a real directory).
//
// The gate is by the literal cleaned path, not by stat, on purpose. The runner is
// containerized and a bind source is resolved by the Docker daemon on the host, so
// an operator's host path is usually not visible in this process; statting it here
// would be a check run in the wrong filesystem, which cannot be trusted. The path
// gate is therefore the reliable guarantee, independent of what this process sees.
var dangerousHostRoots = []string{
	"/proc",
	"/sys",
	"/dev",
	"/run",
	"/var/run",
	"/var/lib/docker",
}

// reservedContainerPaths are mount targets the worker spec already populates
// (hostTaskDir at /workspace, tmpfs at /tmp and /home/exec); an extra bind may not
// take them over.
var reservedContainerPaths = map[string]struct{}{
	"/workspace": {},
	"/tmp":       {},
	"/home/exec": {},
}

// workerExtraBinds parses EnvWorkerExtraBinds on each worker spawn and returns the
// normalized bind specs to append to the worker's HostConfig.Binds. An empty or
// unset value returns nil. Every returned spec is HOST:CONTAINER:ro|rw with both
// paths run through filepath.Clean and an explicit mode, so what was validated is
// exactly what is mounted. Invalid entries are dropped with a log line that names
// the entry and the reason, so an operator mistake is loud and the rest of the
// list is kept.
func workerExtraBinds() []string {
	raw := strings.TrimSpace(os.Getenv(EnvWorkerExtraBinds))
	if raw == "" {
		return nil
	}
	var out []string
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		spec, reason := normalizeExtraBind(entry)
		if reason != "" {
			log.Printf("[runner] %s=%q skipped: %s", EnvWorkerExtraBinds, entry, reason)
			continue
		}
		out = append(out, spec)
	}
	return out
}

// normalizeExtraBind validates one HOST:CONTAINER[:ro|rw] spec. On success it
// returns the canonical spec to mount (cleaned paths and an explicit mode) and an
// empty reason. Otherwise it returns an empty spec and a short reason. The mode
// defaults to ro; only ro and rw are accepted.
func normalizeExtraBind(entry string) (spec string, reason string) {
	parts := strings.Split(entry, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return "", "want HOST:CONTAINER[:ro|rw]"
	}

	mode := "ro"
	if len(parts) == 3 {
		switch parts[2] {
		case "ro", "rw":
			mode = parts[2]
		default:
			return "", fmt.Sprintf("mode %q must be ro or rw", parts[2])
		}
	}

	// Clean first, then validate the cleaned paths, so that a trailing slash
	// (/workspace/) or a .. segment (/workspace/..) cannot slip past the absolute,
	// root and reserved checks below by spelling a reserved or forbidden path a
	// different way.
	host := filepath.Clean(parts[0])
	container := filepath.Clean(parts[1])

	if !filepath.IsAbs(host) || !filepath.IsAbs(container) {
		return "", "host and container paths must be absolute"
	}
	if host == "/" || container == "/" {
		return "", "mounting / is not allowed"
	}
	if _, reserved := reservedContainerPaths[container]; reserved {
		return "", fmt.Sprintf("container path %s is reserved by the worker spec", container)
	}
	if r := dangerousHostReason(host); r != "" {
		return "", r
	}
	// Defence in depth. When the host path is visible to this process -- as
	// /var/run/docker.sock is, since the runner mounts it -- refuse a symlink,
	// socket, device or named pipe outright. This is only authoritative for paths
	// that truly live in the runner's own filesystem; a host-only path is invisible
	// here, its Lstat errors, and it is left to the path gate above. A missing path
	// is never the reason for a drop, so this only ever adds rejections -- it never
	// rejects a legitimate host path for being invisible, and it never resolves a
	// host symlink in the runner's namespace (that would be the wrong filesystem).
	if fi, err := os.Lstat(host); err == nil {
		if r := unsafeFileModeReason(fi.Mode()); r != "" {
			return "", r
		}
	}

	return host + ":" + container + ":" + mode, ""
}

// dangerousHostReason refuses a host path that looks like a socket by name or that
// overlaps one of the refused roots. See dangerousHostRoots for why the check is by
// path rather than by stat. The argument is expected already filepath.Clean'd.
func dangerousHostReason(host string) string {
	if strings.HasSuffix(filepath.Base(host), ".sock") {
		return fmt.Sprintf("host path %s looks like a socket", host)
	}
	for _, root := range dangerousHostRoots {
		if host == root || strings.HasPrefix(host, root+"/") || strings.HasPrefix(root, host+"/") {
			return fmt.Sprintf("host path %s overlaps the refused area %s", host, root)
		}
	}
	return ""
}

// unsafeFileModeReason refuses a bind whose host path is a symlink, socket, device
// or named pipe; only a regular file or a directory may be mounted.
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
