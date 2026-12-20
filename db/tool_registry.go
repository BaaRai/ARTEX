package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Tool health states (spec P0.3). Validated in Go; stored as plain text.
const (
	ToolHealthUnknown     = "unknown"
	ToolHealthHealthy     = "healthy"
	ToolHealthDegraded    = "degraded"
	ToolHealthUnavailable = "unavailable"
)

var validToolHealth = map[string]bool{
	ToolHealthUnknown:     true,
	ToolHealthHealthy:     true,
	ToolHealthDegraded:    true,
	ToolHealthUnavailable: true,
}

// ValidToolHealth reports whether h is a known health state.
func ValidToolHealth(h string) bool { return validToolHealth[h] }

// ResourceLimits bounds one tool execution. Zero on a field means "use the
// platform default" (ClampResourceLimits fills them in).
type ResourceLimits struct {
	CPUMillis      int `json:"cpu_millis"`
	MemoryMB       int `json:"memory_mb"`
	TimeoutSeconds int `json:"timeout_seconds"`
}

// Default per-tool execution limits. Conservative; a tool may raise or lower
// them via its registry entry.
const (
	DefaultToolTimeoutSeconds = 300
	DefaultToolMemoryMB       = 1024
	DefaultToolCPUMillis      = 2000
)

// ClampResourceLimits fills zero fields with defaults and rejects negatives,
// returning a usable limit set. It never returns zero fields.
func ClampResourceLimits(l ResourceLimits) ResourceLimits {
	if l.TimeoutSeconds <= 0 {
		l.TimeoutSeconds = DefaultToolTimeoutSeconds
	}
	if l.MemoryMB <= 0 {
		l.MemoryMB = DefaultToolMemoryMB
	}
	if l.CPUMillis <= 0 {
		l.CPUMillis = DefaultToolCPUMillis
	}
	return l
}

// ToolRegistryMeta is the enrichment record for one tool (spec P0.3). It is a
// view over the registry columns of the tools row; the catalog's description /
// schema / agents / enabled fields are unchanged and handled elsewhere.
type ToolRegistryMeta struct {
	Key              string         `json:"key"`
	Installed        bool           `json:"installed"`
	InstalledVersion string         `json:"installed_version"`
	AvailableVersion string         `json:"available_version"`
	Health           string         `json:"health"`
	License          string         `json:"license"`
	Capabilities     []string       `json:"capabilities"`
	OperatorOnly     bool           `json:"operator_only"`
	ActivityClass    string         `json:"activity_class"`
	ResourceLimits   ResourceLimits `json:"resource_limits"`
	ExecCount        int64          `json:"exec_count"`
	ErrorCount       int64          `json:"error_count"`
	LastSuccessAt    *time.Time     `json:"last_success_at,omitempty"`
	LastError        string         `json:"last_error"`
	LastHealthAt     *time.Time     `json:"last_health_at,omitempty"`
}

// CanAutoChain reports whether the agent may invoke this tool automatically.
// Operator-only tools (intrusive/exploit-capable) and tools known to be
// uninstalled or unavailable are never auto-chained.
func (m *ToolRegistryMeta) CanAutoChain() bool {
	if m == nil {
		return true // no registry entry: unchanged default behaviour
	}
	if m.OperatorOnly {
		return false
	}
	if !m.Installed || m.Health == ToolHealthUnavailable {
		return false
	}
	return true
}

// EffectiveLimits returns the tool's resource limits with defaults filled in.
func (m *ToolRegistryMeta) EffectiveLimits() ResourceLimits {
	if m == nil {
		return ClampResourceLimits(ResourceLimits{})
	}
	return ClampResourceLimits(m.ResourceLimits)
}

var errToolMetaNotFound = errors.New("tool registry entry not found")

// ErrToolMetaNotFound is returned by GetToolRegistryMeta for an unknown tool key.
var ErrToolMetaNotFound = errToolMetaNotFound

// GetToolRegistryMeta loads one tool's registry metadata.
func (d *DB) GetToolRegistryMeta(key string) (*ToolRegistryMeta, error) {
	m := &ToolRegistryMeta{Key: key}
	var caps, limits string
	err := d.QueryRow(`
        SELECT installed, installed_version, available_version, health, license,
               capabilities::text, operator_only, activity_class, resource_limits::text,
               exec_count, error_count, last_success_at, last_error, last_health_at
          FROM tools WHERE key=$1`, key).
		Scan(&m.Installed, &m.InstalledVersion, &m.AvailableVersion, &m.Health, &m.License,
			&caps, &m.OperatorOnly, &m.ActivityClass, &limits,
			&m.ExecCount, &m.ErrorCount, &m.LastSuccessAt, &m.LastError, &m.LastHealthAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errToolMetaNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(caps), &m.Capabilities)
	_ = json.Unmarshal([]byte(limits), &m.ResourceLimits)
	if m.Capabilities == nil {
		m.Capabilities = []string{}
	}
	return m, nil
}

// ListToolRegistryMeta returns registry metadata for every tool, key order.
func (d *DB) ListToolRegistryMeta() ([]ToolRegistryMeta, error) {
	rows, err := d.Query(`
        SELECT key, installed, installed_version, available_version, health, license,
               capabilities::text, operator_only, activity_class, resource_limits::text,
               exec_count, error_count, last_success_at, last_error, last_health_at
          FROM tools ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolRegistryMeta
	for rows.Next() {
		var m ToolRegistryMeta
		var caps, limits string
		if err := rows.Scan(&m.Key, &m.Installed, &m.InstalledVersion, &m.AvailableVersion, &m.Health,
			&m.License, &caps, &m.OperatorOnly, &m.ActivityClass, &limits,
			&m.ExecCount, &m.ErrorCount, &m.LastSuccessAt, &m.LastError, &m.LastHealthAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(caps), &m.Capabilities)
		_ = json.Unmarshal([]byte(limits), &m.ResourceLimits)
		if m.Capabilities == nil {
			m.Capabilities = []string{}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SetToolRegistryMeta writes the operator-editable registry fields for a tool
// (license, capabilities, operator_only, activity_class, resource_limits). It
// does not touch telemetry (exec/error counts, last_*), which RecordToolExecution
// and SetToolHealth own. The tool row must already exist (the catalog seeds it).
func (d *DB) SetToolRegistryMeta(m *ToolRegistryMeta) error {
	if m == nil || m.Key == "" {
		return errors.New("tool registry meta requires a key")
	}
	if m.ActivityClass != "" && !ValidActivityClass(m.ActivityClass) {
		return errors.New("unknown activity_class " + m.ActivityClass)
	}
	caps := m.Capabilities
	if caps == nil {
		caps = []string{}
	}
	capsJSON, _ := json.Marshal(caps)
	limitsJSON, _ := json.Marshal(m.ResourceLimits)
	res, err := d.Exec(`
        UPDATE tools SET license=$2, capabilities=$3::jsonb, operator_only=$4,
               activity_class=$5, resource_limits=$6::jsonb, updated_at=now()
         WHERE key=$1`,
		m.Key, m.License, string(capsJSON), m.OperatorOnly, m.ActivityClass, string(limitsJSON))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errToolMetaNotFound
	}
	return nil
}

// RecordToolExecution updates execution telemetry after a tool run. On success
// it bumps exec_count and stamps last_success_at; on failure it bumps both
// exec_count and error_count and records the (trimmed) error.
func (d *DB) RecordToolExecution(key string, success bool, errMsg string) error {
	errMsg = strings.TrimSpace(errMsg)
	if len(errMsg) > 2000 {
		errMsg = errMsg[:2000]
	}
	_, err := d.Exec(`
        UPDATE tools SET
            exec_count = exec_count + 1,
            error_count = error_count + CASE WHEN $2 THEN 0 ELSE 1 END,
            last_success_at = CASE WHEN $2 THEN now() ELSE last_success_at END,
            last_error = CASE WHEN $2 THEN last_error ELSE $3 END,
            updated_at = now()
         WHERE key=$1`, key, success, errMsg)
	return err
}

// SetToolHealth records a health check result: the health state, the detected
// installed version (when non-empty), and whether it is installed.
func (d *DB) SetToolHealth(key, health, installedVersion string, installed bool) error {
	if !ValidToolHealth(health) {
		return errors.New("invalid tool health " + health)
	}
	_, err := d.Exec(`
        UPDATE tools SET health=$2,
            installed=$4,
            installed_version = CASE WHEN $3 <> '' THEN $3 ELSE installed_version END,
            last_health_at = now(), updated_at = now()
         WHERE key=$1`, key, health, installedVersion, installed)
	return err
}
