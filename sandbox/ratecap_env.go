package sandbox

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// envFloat reads name as a float. An empty or unset value is 0 with no error; a
// value that is present but not a number is an error, so a malformed setting
// stops the proxy rather than being read as off.
func envFloat(name string) (float64, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a number", name, v)
	}
	return f, nil
}

// RateCapFromEnv reads the enforced per-run rate cap from the environment
// (EnvRate*). With every value unset the cap is off and the proxy stays a strict
// passthrough. MaxWait defaults to zero, which refuses a request the moment a
// bucket is empty rather than waiting. A present but malformed value, or a
// semantically invalid combination (see ratecap.RateCap.Validate), is an error.
func RateCapFromEnv() (ratecap.RateCap, error) {
	var c ratecap.RateCap
	var err error
	if c.RunRPS, err = envFloat(EnvRateRunRPS); err != nil {
		return ratecap.RateCap{}, err
	}
	if c.RunBurst, err = envFloat(EnvRateRunBurst); err != nil {
		return ratecap.RateCap{}, err
	}
	if c.HostRPS, err = envFloat(EnvRateHostRPS); err != nil {
		return ratecap.RateCap{}, err
	}
	if c.HostBurst, err = envFloat(EnvRateHostBurst); err != nil {
		return ratecap.RateCap{}, err
	}
	if c.ConnRPS, err = envFloat(EnvRateConnRPS); err != nil {
		return ratecap.RateCap{}, err
	}
	if c.ConnBurst, err = envFloat(EnvRateConnBurst); err != nil {
		return ratecap.RateCap{}, err
	}
	if v := strings.TrimSpace(os.Getenv(EnvRateMaxWait)); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return ratecap.RateCap{}, fmt.Errorf("%s: %q is not a duration", EnvRateMaxWait, v)
		}
		c.MaxWait = d
	}
	if err := c.Validate(); err != nil {
		return ratecap.RateCap{}, err
	}
	return c, nil
}

// RateCapEnvPairs renders c as the environment the egress proxy reads back with
// RateCapFromEnv. An off cap renders nothing, so a run with no cap sets no rate
// variables and the proxy stays a strict passthrough. The runner adds these to
// the proxy's environment; the agent's sandbox never carries them.
func RateCapEnvPairs(c ratecap.RateCap) [][2]string {
	if c.Off() {
		return nil
	}
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	return [][2]string{
		{EnvRateRunRPS, f(c.RunRPS)},
		{EnvRateRunBurst, f(c.RunBurst)},
		{EnvRateHostRPS, f(c.HostRPS)},
		{EnvRateHostBurst, f(c.HostBurst)},
		{EnvRateConnRPS, f(c.ConnRPS)},
		{EnvRateConnBurst, f(c.ConnBurst)},
		{EnvRateMaxWait, c.MaxWait.String()},
	}
}

// MutationCapFromEnv reads the enforced per-run mutation cap from the
// environment (EnvMutation*). All unset is off. A present but malformed value,
// or a half-set cap (see ratecap.MutationCap.Validate), is an error.
func MutationCapFromEnv() (ratecap.MutationCap, error) {
	var c ratecap.MutationCap
	if v := strings.TrimSpace(os.Getenv(EnvMutationWindow)); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return ratecap.MutationCap{}, fmt.Errorf("%s: %q is not a duration", EnvMutationWindow, v)
		}
		c.Window = d
	}
	if v := strings.TrimSpace(os.Getenv(EnvMutationMax)); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return ratecap.MutationCap{}, fmt.Errorf("%s: %q is not a number", EnvMutationMax, v)
		}
		c.Max = n
	}
	if v := strings.TrimSpace(os.Getenv(EnvMutationPause)); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return ratecap.MutationCap{}, fmt.Errorf("%s: %q is not a duration", EnvMutationPause, v)
		}
		c.Pause = d
	}
	if err := c.Validate(); err != nil {
		return ratecap.MutationCap{}, err
	}
	return c, nil
}

// MutationCapEnvPairs renders c as the environment MutationCapFromEnv reads
// back. An off cap renders nothing.
func MutationCapEnvPairs(c ratecap.MutationCap) [][2]string {
	if c.Off() {
		return nil
	}
	return [][2]string{
		{EnvMutationWindow, c.Window.String()},
		{EnvMutationMax, strconv.Itoa(c.Max)},
		{EnvMutationPause, c.Pause.String()},
	}
}
