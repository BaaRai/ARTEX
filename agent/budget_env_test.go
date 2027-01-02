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
		{"ARTEX_TASK_BUDGET_TOKENS", "9223372036854775806"},
		{"ARTEX_TASK_BUDGET_TURNS", "9223372036854775806"},
		{"ARTEX_INTENT_BUDGET_TOKENS", "9223372036854775806"},
		{"ARTEX_INTENT_BUDGET_TURNS", "+9223372036854775806"},
		{"ARTEX_TASK_BUDGET_COST", "9223372036854.775806"},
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
	const (
		tokens = "ARTEX_TASK_BUDGET_TOKENS"
		cost   = "ARTEX_TASK_BUDGET_COST"

		minus      = "has a minus sign: write"
		plus       = "has a plus sign, which is not read in an amount"
		exponent   = "uses exponent notation"
		point      = "has a decimal point, and this limit counts whole units"
		points     = "has more than one decimal point"
		places     = "has more than 6 decimal places"
		tooLarge   = "is too large"
		currency   = "has a currency sign"
		comma      = "uses a comma where the decimal point belongs, or as a separator"
		separator  = "has a separator between the digits"
		notNumber  = "is not a number"
		wantTokens = ": write a whole number such as 500000"
		wantCost   = ": write an amount such as 12.50"
	)
	unit := func(u string) string {
		return `has "` + u + `" next to the number, and a unit or multiplier is not read`
	}
	for _, tc := range []struct{ name, value, reason string }{
		{tokens, "500k", unit("k") + wantTokens},
		{tokens, "2M", unit("M")},
		{tokens, "5 USD", unit("USD")},
		{tokens, "-500k", unit("k")},
		{tokens, "50%", unit("%")},
		{tokens, "1e", unit("e")},
		{tokens, "1,000,000", separator},
		{tokens, "1_000_000", separator},
		{tokens, "1 000 000", separator},
		{tokens, "1'000", separator},
		{tokens, "12,50", separator},
		{tokens, "-1,000", separator},
		{tokens, "1e6", exponent},
		{tokens, "1E6", exponent},
		{tokens, "+1e6", exponent},
		{tokens, "1e999", exponent},
		{tokens, "2.5", point},
		{tokens, "+5.5", point},
		{tokens, "5.", point},
		{tokens, "-5", minus},
		{tokens, "-1e6", minus},
		{tokens, "99999999999999999999", tooLarge},
		{tokens, "9223372036854775807", tooLarge},
		{tokens, "+9223372036854775807", tooLarge},
		{"ARTEX_TASK_BUDGET_TURNS", "9223372036854775807", tooLarge},
		{"ARTEX_INTENT_BUDGET_TOKENS", "9223372036854775807", tooLarge},
		{"ARTEX_INTENT_BUDGET_TURNS", "9223372036854775807", tooLarge},
		{cost, "9223372036854.775807", tooLarge},
		{tokens, "+99999999999999999999", tooLarge},
		{tokens, "$5", currency},
		{tokens, "1.2.3", points},
		{tokens, "unlimited", notNumber},
		{tokens, "-", notNumber},
		{tokens, "-abc", notNumber},
		{tokens, "+", notNumber},
		{tokens, "++5", notNumber},
		{tokens, "k", notNumber},
		{tokens, "0x10", notNumber},
		{tokens, "NaN", notNumber},
		{tokens, "inf", notNumber},
		{tokens, "1/2", notNumber},
		{tokens, "~500", notNumber},
		{tokens, "٥٠٠", notNumber},
		{tokens, "5 5 k", unit("k")},
		{tokens, "_5", separator},
		{tokens, "5_", separator},
		{cost, "+1", plus + wantCost},
		{cost, "+12.50", plus},
		{cost, "+0", plus},
		{cost, "+99999999999999999999", plus},
		{cost, "-1", minus},
		{cost, "-0", minus},
		{cost, "$12.50", currency + wantCost},
		{cost, "5$", currency},
		{cost, "+$5", currency},
		{cost, "12,50", comma},
		{cost, "5,", comma},
		{cost, "-1,000", comma},
		{cost, "1,000.50", separator},
		{cost, "1 000", separator},
		{cost, "5USD", unit("USD")},
		{cost, "USD 5", unit("USD")},
		{cost, "12.50USD", unit("USD")},
		{cost, "1.1234567", places},
		{cost, "1.00000001", places},
		{cost, "1.2.3", points},
		{cost, "1e3", exponent},
		{cost, "+1e6", exponent},
		{cost, "99999999999999999999", tooLarge},
		{cost, "99999999999999999999.5", tooLarge},
		{cost, "free", notNumber},
		{cost, ".", notNumber},
		{cost, "..", notNumber},
		{cost, "-", notNumber},
		{cost, "NaN", notNumber},
		{cost, "0x10", notNumber},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			clearBudgetEnv(t)
			t.Setenv(tc.name, tc.value)
			if task, _ := BudgetsFromEnv(); task != (Budget{Tokens: Unlimited, Turns: Unlimited, CostMicros: Unlimited}) {
				t.Fatalf("%s=%q sets a limit (%+v), so it must not be rejected", tc.name, tc.value, task)
			}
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
