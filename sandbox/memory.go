package sandbox

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Worker memory limit (issue #1331): the hard memory cap the runner gives
// every task worker container (Docker HostConfig.Memory, Kubernetes
// limits.memory). The egress proxy keeps its own 256 MiB cap and a task's
// stdio MCP containers keep their per-profile memory_mib (docs/MCP-CONTAINERS.md);
// only the worker follows this setting.
//
// The limit is the container's boot configuration: a worker created before a
// change keeps the limit it was created with until the runner rewrites it
// (Docker: container update, or removal when the new limit is unlimited;
// Kubernetes: pod recreation, which cannot update a running pod).
const (
	// EnvWorkerMemoryLimit is the runner boot configuration: an empty value
	// keeps DefaultWorkerMemoryBytes, "unlimited" lifts the limit, and a size
	// spec raises or lowers it within the bounds below. The System settings
	// page overrides it at runtime; the runner reads it once at startup.
	EnvWorkerMemoryLimit = "ARTEX_WORKER_MEMORY_LIMIT"

	// DefaultWorkerMemoryBytes is the worker limit when nothing configures
	// it: 2 GiB, the value hardcoded before the setting existed.
	DefaultWorkerMemoryBytes = int64(2) << 30
	// WorkerMemoryUnlimited is the sentinel for a lifted memory limit.
	WorkerMemoryUnlimited = int64(-1)
	// MinWorkerMemoryBytes and MaxWorkerMemoryBytes bound a configured
	// limit. Unlimited is an explicit opt-out and passes the bounds.
	MinWorkerMemoryBytes = int64(256) << 20
	MaxWorkerMemoryBytes = int64(64) << 30
)

// workerMemorySpecRE is one size spec: digits with an optional binary
// suffix (Docker-style b/k/m/g, the kb/mib/gb spellings and the Kubernetes
// Ki/Mi/Gi spellings), case-insensitive. Every suffix is 1024-based.
var workerMemorySpecRE = regexp.MustCompile(`^([0-9]+)(b|k|ki|kb|kib|m|mi|mb|mib|g|gi|gb|gib)?$`)

var errWorkerMemorySpec = errors.New("worker memory limit must be a size (e.g. 4g), \"unlimited\", or empty for the default")

// ParseWorkerMemoryLimit parses an administrator worker memory spec:
//
//	""          -> DefaultWorkerMemoryBytes
//	"unlimited" -> WorkerMemoryUnlimited
//	<digits><suffix> or <digits> -> bytes; suffixes b, kb/kib, m/mb/mib,
//	                            g/gb/gib are binary (1024-based)
//
// A sized limit must fall within [MinWorkerMemoryBytes, MaxWorkerMemoryBytes].
func ParseWorkerMemoryLimit(spec string) (int64, error) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if len(s) > 32 {
		return 0, errWorkerMemorySpec
	}
	switch s {
	case "":
		return DefaultWorkerMemoryBytes, nil
	case "unlimited":
		return WorkerMemoryUnlimited, nil
	}
	m := workerMemorySpecRE.FindStringSubmatch(s)
	if m == nil {
		return 0, errWorkerMemorySpec
	}
	n, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		return 0, errWorkerMemorySpec
	}
	var mult int64 = 1
	switch m[2] {
	case "k", "ki", "kb", "kib":
		mult = 1024
	case "m", "mi", "mb", "mib":
		mult = 1024 << 10
	case "g", "gi", "gb", "gib":
		mult = 1024 << 20
	}
	// Guard the multiply: n is at most 64-bit and mult at most 2^30, so
	// n > Max/mult is the only overflow window, checked before multiplying.
	if n > uint64(MaxWorkerMemoryBytes)/uint64(mult) {
		return 0, fmt.Errorf("worker memory limit %q exceeds %d bytes", spec, MaxWorkerMemoryBytes)
	}
	bytes := int64(n) * mult
	if bytes < MinWorkerMemoryBytes {
		return 0, fmt.Errorf("worker memory limit %q is below %d bytes", spec, MinWorkerMemoryBytes)
	}
	return bytes, nil
}

// FormatWorkerMemoryBytes renders a limit back to its canonical spec string:
// WorkerMemoryUnlimited as "unlimited", whole GiB as "Ng", whole MiB as "Nm",
// anything else as plain bytes.
func FormatWorkerMemoryBytes(n int64) string {
	if n == WorkerMemoryUnlimited {
		return "unlimited"
	}
	if n%(1024<<20) == 0 {
		return strconv.FormatInt(n/(1024<<20), 10) + "g"
	}
	if n%(1024<<10) == 0 {
		return strconv.FormatInt(n/(1024<<10), 10) + "m"
	}
	return strconv.FormatInt(n, 10)
}

// FormatWorkerMemoryQuantity renders a limit as a Kubernetes quantity string
// (Gi/Mi when whole, plain bytes otherwise); WorkerMemoryUnlimited yields the
// "unlimited" marker a pod spec omits its memory limit for.
func FormatWorkerMemoryQuantity(n int64) string {
	if n == WorkerMemoryUnlimited {
		return "unlimited"
	}
	if n%(1024<<20) == 0 {
		return strconv.FormatInt(n/(1024<<20), 10) + "Gi"
	}
	if n%(1024<<10) == 0 {
		return strconv.FormatInt(n/(1024<<10), 10) + "Mi"
	}
	return strconv.FormatInt(n, 10)
}

// ParseKubeMemoryQuantity reads the Kubernetes memory quantity forms the
// backend accepts in ARTEX_KUBE_WORKER_MEMORY_LIMIT (plain bytes or a Ki/Mi/Gi
// style suffix) plus the "unlimited" marker, into bytes.
func ParseKubeMemoryQuantity(q string) (int64, error) {
	s := strings.TrimSpace(q)
	if s == "" {
		return DefaultWorkerMemoryBytes, nil
	}
	if strings.EqualFold(s, "unlimited") {
		return WorkerMemoryUnlimited, nil
	}
	m := workerMemorySpecRE.FindStringSubmatch(strings.ToLower(s))
	if m == nil {
		return 0, fmt.Errorf("kubernetes memory quantity %q is not a plain bytes or Ki/Mi/Gi value", q)
	}
	n, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("kubernetes memory quantity %q: %w", q, err)
	}
	var mult int64 = 1
	switch m[2] {
	case "k", "ki", "kb", "kib":
		mult = 1024
	case "m", "mi", "mb", "mib":
		mult = 1024 << 10
	case "g", "gi", "gb", "gib":
		mult = 1024 << 20
	}
	if n > uint64(math.MaxInt64)/uint64(mult) {
		return 0, fmt.Errorf("kubernetes memory quantity %q overflows", q)
	}
	return int64(n) * mult, nil
}

// WorkerMemoryConfig is a runner's effective worker memory configuration:
// the canonical spec string and the limit in bytes (WorkerMemoryUnlimited
// when the limit is lifted).
type WorkerMemoryConfig struct {
	WorkerMemoryLimit string `json:"worker_memory_limit"`
	WorkerMemoryBytes int64  `json:"worker_memory_bytes"`
}

// workerMemoryState holds one backend's effective worker memory limit and
// the boot value a "" spec resets to. Guarded by the backend's own lock.
type workerMemoryState struct {
	bytes     int64 // effective limit (WorkerMemoryUnlimited when lifted)
	bootBytes int64 // the limit the backend started with
}

// parseWorkerMemorySpec resolves a runtime spec against a boot value: ""
// keeps the boot value, anything else must parse as a size or "unlimited".
func parseWorkerMemorySpec(spec string, bootBytes int64) (int64, error) {
	if strings.TrimSpace(spec) == "" {
		return bootBytes, nil
	}
	return ParseWorkerMemoryLimit(spec)
}

// WorkerMemoryApply is the result of setting the worker memory limit: the
// applied configuration, how many live workers it reached, and any warning
// (a live worker that could not be rewritten keeps its old limit until the
// runner recreates it).
type WorkerMemoryApply struct {
	WorkerMemoryConfig
	LiveWorkers int      `json:"live_workers"`
	Warnings    []string `json:"warnings,omitempty"`
}

// WorkerMemoryConfigurator is implemented by container backends that accept a
// runtime worker memory override from the panel (DockerBackend and
// KubernetesBackend). spec "" resets the limit to the backend's boot value.
type WorkerMemoryConfigurator interface {
	WorkerMemoryLimitBytes() int64
	SetWorkerMemoryLimit(ctx context.Context, spec string) (WorkerMemoryApply, error)
}
