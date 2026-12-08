package intercept

import "testing"

func TestRiskThresholdClampsAndReports(t *testing.T) {
	var i Interceptor
	if got := i.RiskThreshold(); got != 0 {
		t.Fatalf("default RiskThreshold = %d, want 0 (off)", got)
	}

	i.SetRiskThreshold(-5)
	if got := i.RiskThreshold(); got != 0 {
		t.Fatalf("RiskThreshold after -5 = %d, want 0", got)
	}

	i.SetRiskThreshold(150)
	if got := i.RiskThreshold(); got != riskMax {
		t.Fatalf("RiskThreshold after 150 = %d, want %d", got, riskMax)
	}

	i.SetRiskThreshold(70)
	if got := i.RiskThreshold(); got != 70 {
		t.Fatalf("RiskThreshold = %d, want 70", got)
	}

	i.SetRiskThreshold(0)
	if got := i.RiskThreshold(); got != 0 {
		t.Fatalf("RiskThreshold after reset = %d, want 0", got)
	}
}
