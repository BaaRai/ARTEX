package sandbox

import (
	"fmt"
	"strconv"
	"strings"
)

// artex-nmap limits the runner passes into the worker environment. Unset keeps
// the wrapper defaults (65535 connections per run, 300 seconds per run).
const (
	EnvNmapMaxProbes         = "ARTEX_NMAP_MAX_PROBES"
	EnvNmapScanBudgetSeconds = "ARTEX_NMAP_SCAN_BUDGET_S"

	MaxNmapMaxProbes         = 65535
	MaxNmapScanBudgetSeconds = 86400
)

// ParseNmapMaxProbes parses ARTEX_NMAP_MAX_PROBES. Empty returns 0, meaning the
// wrapper default applies. A set value must be 1..MaxNmapMaxProbes.
func ParseNmapMaxProbes(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxNmapMaxProbes {
		return 0, fmt.Errorf("%s must be a whole number from 1 to %d", EnvNmapMaxProbes, MaxNmapMaxProbes)
	}
	return n, nil
}

// ParseNmapScanBudgetSeconds parses ARTEX_NMAP_SCAN_BUDGET_S. Empty returns 0,
// meaning the wrapper default applies. A set value must be 1..MaxNmapScanBudgetSeconds.
func ParseNmapScanBudgetSeconds(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxNmapScanBudgetSeconds {
		return 0, fmt.Errorf("%s must be a whole number of seconds from 1 to %d", EnvNmapScanBudgetSeconds, MaxNmapScanBudgetSeconds)
	}
	return n, nil
}

// NmapWorkerEnv returns the worker environment entries for the configured
// artex-nmap limits. A zero value leaves that variable out, so the wrapper
// default applies.
func NmapWorkerEnv(maxProbes, budgetSeconds int) [][2]string {
	var out [][2]string
	if maxProbes > 0 {
		out = append(out, [2]string{EnvNmapMaxProbes, strconv.Itoa(maxProbes)})
	}
	if budgetSeconds > 0 {
		out = append(out, [2]string{EnvNmapScanBudgetSeconds, strconv.Itoa(budgetSeconds)})
	}
	return out
}

// NmapWorkerEnvOverride returns both variables for a Docker exec on a reused
// worker: a set limit carries its current value, an unset limit carries an
// empty value so the exec overrides the value the container was created with
// and the wrapper falls back to its default.
func NmapWorkerEnvOverride(maxProbes, budgetSeconds int) [][2]string {
	value := func(n int) string {
		if n > 0 {
			return strconv.Itoa(n)
		}
		return ""
	}
	return [][2]string{
		{EnvNmapMaxProbes, value(maxProbes)},
		{EnvNmapScanBudgetSeconds, value(budgetSeconds)},
	}
}
