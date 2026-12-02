package sandbox

import (
	"fmt"
	"log"
	"os"
	"strings"
)

// EnvWorkerExtraBinds appends operator-approved bind mounts to every spawned
// worker in addition to the default /workspace mount. Comma-separated Docker
// bind specs (HOST:CONTAINER[:ro|rw]). Paths that are not absolute, specs that
// mount / or a reserved container path, or an unknown mode are skipped with a
// log line; the remaining entries are kept.
const EnvWorkerExtraBinds = "ARTEX_WORKER_EXTRA_BINDS"

// workerExtraBinds parses EnvWorkerExtraBinds on each worker spawn. An empty
// or unset value returns nil. Invalid entries are dropped with a log line that
// names the entry and the reason, so the operator sees exactly what was
// rejected.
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
		if reason, ok := validateExtraBind(entry); !ok {
			log.Printf("sandbox: %s=%q skipped: %s", EnvWorkerExtraBinds, entry, reason)
			continue
		}
		out = append(out, entry)
	}
	return out
}

// reservedContainerPaths cannot be overridden by an extra bind because the
// worker spec already populates them (hostTaskDir at /workspace, tmpfs at /tmp
// and /home/exec).
var reservedContainerPaths = map[string]struct{}{
	"/workspace": {},
	"/tmp":       {},
	"/home/exec": {},
}

// validateExtraBind returns ("", true) when entry is a safe-looking Docker
// bind spec. Otherwise it returns a short reason and false. The validation is
// intentionally cheap: it rejects obvious mistakes (relative paths, /, three
// reserved paths, unknown modes) and trusts the operator for everything else.
func validateExtraBind(entry string) (string, bool) {
	parts := strings.Split(entry, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return "want HOST:CONTAINER[:ro|rw]", false
	}
	host, container := parts[0], parts[1]
	if !strings.HasPrefix(host, "/") || !strings.HasPrefix(container, "/") {
		return "host and container paths must be absolute", false
	}
	if host == "/" || container == "/" {
		return "mounting / is not allowed", false
	}
	if _, reserved := reservedContainerPaths[container]; reserved {
		return fmt.Sprintf("container path %s is reserved by the worker spec", container), false
	}
	if len(parts) == 3 {
		switch parts[2] {
		case "ro", "rw":
		default:
			return fmt.Sprintf("mode %q must be ro or rw", parts[2]), false
		}
	}
	return "", true
}
