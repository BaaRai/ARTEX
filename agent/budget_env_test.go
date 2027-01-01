package agent

import (
	"strings"
	"testing"
)

var budgetEnvNames = []string{
	"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_TASK_BUDGET_COST", "ARTEX_TASK_BUDGET_USD",
	"ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_COST", "ARTEX_INTENT_BUDGET_USD",
}

func clearBudgetEnv(t *testing.T) {
	t.Helper()
	for _, name := range budgetEnvNames {
		t.Setenv(name, "")
	}
}

func TestValidateBudgetEnvAcceptsEveryValueThatSetsOrLiftsALimit(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"ARTEX_TASK_BUDGET_TOKENS", ""},
		{"ARTEX_TASK_BUDGET_TOKENS", "0"},
		{"ARTEX_TASK_BUDGET_TOKENS", " 500000 "},
		{"ARTEX_TASK_BUDGET_TURNS", "40"},
		{"ARTEX_INTENT_BUDGET_TOKENS", "+120000"},
		{"ARTEX_INTENT_BUDGET_TURNS", "007"},
		{"ARTEX_TASK_BUDGET_COST", "0"},
		{"ARTEX_TASK_BUDGET_COST", "0.00"},
		{"ARTEX_TASK_BUDGET_COST", "12.50"},
		{"ARTEX_TASK_BUDGET_COST", ".5"},
		{"ARTEX_TASK_BUDGET_USD", "3"},
		{"ARTEX_INTENT_BUDGET_COST", "0.000001"},
		{"ARTEX_INTENT_BUDGET_USD", "2.5"},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			clearBudgetEnv(t)
			t.Setenv(tc.name, tc.value)
			if err := ValidateBudgetEnv(); err != nil {
				t.Fatalf("%s=%q was rejected: %v", tc.name, tc.value, err)
			}
			task, intent := BudgetsFromEnv()
			wantLimit := strings.Trim(strings.TrimSpace(tc.value), "0.") != ""
			if gotLimit := task != (Budget{Tokens: Unlimited, Turns: Unlimited, CostMicros: Unlimited}) ||
				intent != (Budget{Tokens: Unlimited, Turns: Unlimited, CostMicros: Unlimited}); gotLimit != wantLimit {
				t.Fatalf("%s=%q: a limit is set = %v, want %v", tc.name, tc.value, gotLimit, wantLimit)
			}
		})
	}
}

func TestValidateBudgetEnvRejectsValuesThatWouldSilentlyMeanNoLimit(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"ARTEX_TASK_BUDGET_TOKENS", "500k"},
		{"ARTEX_TASK_BUDGET_TOKENS", "1,000,000"},
		{"ARTEX_TASK_BUDGET_TOKENS", "1_000_000"},
		{"ARTEX_TASK_BUDGET_TOKENS", "1e6"},
		{"ARTEX_TASK_BUDGET_TOKENS", "2.5"},
		{"ARTEX_TASK_BUDGET_TURNS", "-5"},
		{"ARTEX_TASK_BUDGET_TURNS", "unlimited"},
		{"ARTEX_INTENT_BUDGET_TOKENS", "99999999999999999999"},
		{"ARTEX_INTENT_BUDGET_TURNS", "ten"},
		{"ARTEX_TASK_BUDGET_COST", "$12.50"},
		{"ARTEX_TASK_BUDGET_COST", "12,50"},
		{"ARTEX_TASK_BUDGET_COST", "1.1234567"},
		{"ARTEX_TASK_BUDGET_COST", "-1"},
		{"ARTEX_TASK_BUDGET_COST", "."},
		{"ARTEX_TASK_BUDGET_USD", "5 USD"},
		{"ARTEX_INTENT_BUDGET_COST", "1.2.3"},
		{"ARTEX_INTENT_BUDGET_USD", "free"},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			clearBudgetEnv(t)
			t.Setenv(tc.name, tc.value)
			task, intent := BudgetsFromEnv()
			none := Budget{Tokens: Unlimited, Turns: Unlimited, CostMicros: Unlimited}
			if task != none || intent != none {
				t.Fatalf("%s=%q sets a limit (%+v, %+v), so it must not be listed here", tc.name, tc.value, task, intent)
			}
			err := ValidateBudgetEnv()
			if err == nil {
				t.Fatalf("%s=%q was accepted although it sets no limit", tc.name, tc.value)
			}
			if !strings.Contains(err.Error(), tc.name+"=") || !strings.Contains(err.Error(), tc.value) {
				t.Fatalf("error %q does not name %s and its value", err, tc.name)
			}
		})
	}
}

func TestValidateBudgetEnvReportsEveryInvalidVariable(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "500k")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "40")
	t.Setenv("ARTEX_INTENT_BUDGET_COST", "$5")
	err := ValidateBudgetEnv()
	if err == nil {
		t.Fatal("two invalid variables were accepted")
	}
	for _, name := range []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_COST"} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("error %q does not name %s", err, name)
		}
	}
	if strings.Contains(err.Error(), "ARTEX_TASK_BUDGET_TURNS") {
		t.Fatalf("error %q names a valid variable", err)
	}
}

func TestValidateBudgetEnvChecksTheCostVariableThatIsRead(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_COST", "10")
	t.Setenv("ARTEX_TASK_BUDGET_USD", "not read")
	if err := ValidateBudgetEnv(); err != nil {
		t.Fatalf("the alias is not read while ARTEX_TASK_BUDGET_COST is set, but it was rejected: %v", err)
	}
	t.Setenv("ARTEX_TASK_BUDGET_COST", "")
	if err := ValidateBudgetEnv(); err == nil || !strings.Contains(err.Error(), "ARTEX_TASK_BUDGET_USD") {
		t.Fatalf("the alias is read while ARTEX_TASK_BUDGET_COST is unset, got %v", err)
	}
}

func TestValidateBudgetEnvSaysWhatIsWrongWithTheValue(t *testing.T) {
	for _, tc := range []struct{ name, value, reason string }{
		{"ARTEX_TASK_BUDGET_TOKENS", "500k", `ends in "k", and a unit or multiplier is not read: write a whole number such as 500000`},
		{"ARTEX_TASK_BUDGET_TOKENS", "2M", `ends in "M", and a unit or multiplier is not read`},
		{"ARTEX_TASK_BUDGET_TOKENS", "1,000,000", "has a separator between the digits"},
		{"ARTEX_TASK_BUDGET_TOKENS", "1_000_000", "has a separator between the digits"},
		{"ARTEX_TASK_BUDGET_TOKENS", "1 000 000", "has a separator between the digits"},
		{"ARTEX_TASK_BUDGET_TOKENS", "1e6", "uses exponent notation"},
		{"ARTEX_TASK_BUDGET_TOKENS", "2.5", "has a decimal point, and this limit counts whole units"},
		{"ARTEX_TASK_BUDGET_TURNS", "-5", "is negative"},
		{"ARTEX_TASK_BUDGET_TURNS", "unlimited", "is not a number"},
		{"ARTEX_INTENT_BUDGET_TOKENS", "99999999999999999999", "is too large"},
		{"ARTEX_TASK_BUDGET_COST", "$12.50", "has a currency sign: write an amount such as 12.50"},
		{"ARTEX_TASK_BUDGET_COST", "12,50", "uses a comma where the decimal point belongs, or as a separator"},
		{"ARTEX_TASK_BUDGET_COST", "1,000.50", "has a separator between the digits"},
		{"ARTEX_TASK_BUDGET_COST", "5USD", `ends in "USD", and a unit or multiplier is not read`},
		{"ARTEX_TASK_BUDGET_COST", "1.1234567", "has more than 6 decimal places"},
		{"ARTEX_TASK_BUDGET_COST", "1.2.3", "has more than one decimal point"},
		{"ARTEX_TASK_BUDGET_COST", "-1", "is negative"},
		{"ARTEX_TASK_BUDGET_COST", "1e3", "uses exponent notation"},
		{"ARTEX_TASK_BUDGET_COST", "99999999999999999999", "is too large"},
		{"ARTEX_INTENT_BUDGET_USD", "free", "is not a number"},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			clearBudgetEnv(t)
			t.Setenv(tc.name, tc.value)
			err := ValidateBudgetEnv()
			if err == nil {
				t.Fatalf("%s=%q was accepted", tc.name, tc.value)
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("error %q does not say %q", err, tc.reason)
			}
			if !strings.HasSuffix(err.Error(), "use 0 or leave the variable unset for no limit") {
				t.Fatalf("error %q does not say how to run without a limit", err)
			}
		})
	}
}
