package agent

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

func ValidateStrictModeEnv() error {
	var invalid []string
	if raw := os.Getenv("ARTEX_CAPABILITY_STRICT"); raw != "" && raw != "1" {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "0", "false", "off", "no":
		default:
			invalid = append(invalid, fmt.Sprintf("ARTEX_CAPABILITY_STRICT=%q does not turn the strict capability mode on, only 1 does: write 1 for on, or 0 for off", raw))
		}
	}
	if err := ValidateSwitchEnv("ARTEX_GATE_CONSTANT_STRICT", "ARTEX_CTF_STRICT"); err != nil {
		invalid = append(invalid, err.Error())
	}
	if len(invalid) == 0 {
		return nil
	}
	return errors.New(strings.Join(invalid, "; "))
}

func ValidateSwitchEnv(names ...string) error {
	var invalid []string
	for _, name := range names {
		raw := strings.TrimSpace(os.Getenv(name))
		switch strings.ToLower(raw) {
		case "", "1", "true", "on", "yes", "0", "false", "off", "no":
			continue
		}
		invalid = append(invalid, fmt.Sprintf("%s=%q is not a value that turns it on or off: write 1, true, on or yes for on, or 0, false, off or no for off", name, raw))
	}
	if len(invalid) == 0 {
		return nil
	}
	return errors.New(strings.Join(invalid, "; "))
}
