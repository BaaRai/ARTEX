package server

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/llmpool"
)

func ValidateLimitEnv() error {
	var invalid []string
	if raw := strings.TrimSpace(os.Getenv("ARTEX_HEAVY_TASK_CONCURRENCY")); raw != "" {
		if _, ok := parseHeavyConcurrency(raw); !ok {
			invalid = append(invalid, fmt.Sprintf("ARTEX_HEAVY_TASK_CONCURRENCY=%q is not a whole number from 0 to 100, so heavy tasks would run without a cap: write how many may run together, or 0 for no cap", raw))
		}
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE")); raw != "" {
		if _, ok := parseProfileMaxInFlight(raw); !ok {
			invalid = append(invalid, fmt.Sprintf("ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE=%q is not a whole number from 1 to %d, so model calls would run without a cap: write how many calls one profile may run together, or 0 or off for no cap", raw, llmpool.MaxProfileInFlight))
		}
	}
	if err := agent.ValidateSwitchEnv("ARTEX_CLEAN_ROOM_RETEST"); err != nil {
		invalid = append(invalid, err.Error())
	}
	if len(invalid) == 0 {
		return nil
	}
	return errors.New(strings.Join(invalid, "; "))
}
