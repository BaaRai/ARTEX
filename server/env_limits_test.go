package server

import (
	"strings"
	"testing"
)

func clearLimitEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"ARTEX_HEAVY_TASK_CONCURRENCY", "ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE", "ARTEX_CLEAN_ROOM_RETEST"} {
		t.Setenv(name, "")
	}
}

func TestValidateLimitEnvMatchesTheHeavyTaskCapThatIsUsed(t *testing.T) {
	for value, want := range map[string]struct {
		accepted bool
		limit    int
	}{
		"":     {true, 0},
		"0":    {true, 0},
		"1":    {true, 1},
		" 4 ":  {true, 4},
		"100":  {true, 100},
		"101":  {false, 0},
		"-1":   {false, 0},
		"two":  {false, 0},
		"1.5":  {false, 0},
		"2x":   {false, 0},
		"none": {false, 0},
	} {
		t.Run("ARTEX_HEAVY_TASK_CONCURRENCY="+value, func(t *testing.T) {
			clearLimitEnv(t)
			t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", value)
			if got := (&Manager{}).HeavyConcurrencyLimit(); got != want.limit {
				t.Fatalf("%q: cap in use = %d, want %d", value, got, want.limit)
			}
			err := ValidateLimitEnv()
			if (err == nil) != want.accepted {
				t.Fatalf("%q: accepted = %v, want %v (%v)", value, err == nil, want.accepted, err)
			}
			if err != nil && !strings.Contains(err.Error(), "ARTEX_HEAVY_TASK_CONCURRENCY=") {
				t.Fatalf("error %q does not name the variable", err)
			}
		})
	}
}

func TestValidateLimitEnvMatchesTheModelCallCapThatIsUsed(t *testing.T) {
	for value, want := range map[string]struct {
		accepted bool
		limit    int
	}{
		"":          {true, 0},
		"0":         {true, 0},
		"off":       {true, 0},
		"unlimited": {true, 0},
		"false":     {true, 0},
		"none":      {true, 0},
		" OFF ":     {true, 0},
		"1":         {true, 1},
		" 8 ":       {true, 8},
		"-1":        {false, 0},
		"100000":    {false, 0},
		"four":      {false, 0},
		"2.5":       {false, 0},
		"on":        {false, 0},
	} {
		t.Run("ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE="+value, func(t *testing.T) {
			clearLimitEnv(t)
			t.Setenv("ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE", value)
			if got, _ := parseProfileMaxInFlight(value); got != want.limit {
				t.Fatalf("%q: cap in use = %d, want %d", value, got, want.limit)
			}
			err := ValidateLimitEnv()
			if (err == nil) != want.accepted {
				t.Fatalf("%q: accepted = %v, want %v (%v)", value, err == nil, want.accepted, err)
			}
			if err != nil && !strings.Contains(err.Error(), "ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE=") {
				t.Fatalf("error %q does not name the variable", err)
			}
		})
	}
}

func TestValidateLimitEnvMatchesWhatTheCleanRoomSwitchReads(t *testing.T) {
	for value, want := range map[string]struct{ accepted, on bool }{
		"":        {true, false},
		"on":      {true, true},
		"1":       {true, true},
		"TRUE":    {true, true},
		"yes":     {true, true},
		"off":     {true, false},
		"0":       {true, false},
		"no":      {true, false},
		"enabled": {false, false},
		"onn":     {false, false},
		"y":       {false, false},
	} {
		t.Run("ARTEX_CLEAN_ROOM_RETEST="+value, func(t *testing.T) {
			clearLimitEnv(t)
			t.Setenv("ARTEX_CLEAN_ROOM_RETEST", value)
			if got := cleanRoomEnabled(); got != want.on {
				t.Fatalf("%q: clean room on = %v, want %v", value, got, want.on)
			}
			err := ValidateLimitEnv()
			if (err == nil) != want.accepted {
				t.Fatalf("%q: accepted = %v, want %v (%v)", value, err == nil, want.accepted, err)
			}
			if err != nil && !strings.Contains(err.Error(), "ARTEX_CLEAN_ROOM_RETEST=") {
				t.Fatalf("error %q does not name the variable", err)
			}
		})
	}
}

func TestValidateLimitEnvReportsEveryUnreadableVariable(t *testing.T) {
	clearLimitEnv(t)
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "two")
	t.Setenv("ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE", "4")
	t.Setenv("ARTEX_CLEAN_ROOM_RETEST", "enabled")
	err := ValidateLimitEnv()
	if err == nil {
		t.Fatal("two unreadable variables were accepted")
	}
	for _, name := range []string{"ARTEX_HEAVY_TASK_CONCURRENCY=", "ARTEX_CLEAN_ROOM_RETEST="} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("error %q does not name %s", err, name)
		}
	}
	if strings.Contains(err.Error(), "ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE=") {
		t.Fatalf("error %q names a readable variable", err)
	}
}
