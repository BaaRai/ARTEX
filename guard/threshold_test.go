package guard

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestRiskThresholdDecision(t *testing.T) {
	allow := intercept.Decision{Action: "allow", Message: "judge allowed"}
	ask := intercept.Decision{Action: "ask", Message: "judge asks"}
	deny := intercept.Decision{Action: "deny", Message: "judge denied"}

	tests := []struct {
		name      string
		risk      intercept.RiskReport
		threshold int
		judge     func() (intercept.Decision, bool)
		want      string
		wantMsg   string
		wantCalls int
	}{
		{
			name:      "below the floor is allowed without calling the judge",
			risk:      intercept.RiskReport{Score: 10, Level: "low"},
			threshold: 70,
			judge: func() (intercept.Decision, bool) {
				return ask, true
			},
			want:      "allow",
			wantMsg:   "below approval threshold 70",
			wantCalls: 0,
		},
		{
			name:      "at the floor with a judge keeps the judge decision",
			risk:      intercept.RiskReport{Score: 70, Level: "high"},
			threshold: 70,
			judge: func() (intercept.Decision, bool) {
				return ask, true
			},
			want:      "ask",
			wantMsg:   "judge asks",
			wantCalls: 1,
		},
		{
			name:      "at the floor without a judge asks a human",
			risk:      intercept.RiskReport{Score: 70, Level: "high"},
			threshold: 70,
			judge: func() (intercept.Decision, bool) {
				return intercept.Decision{}, false
			},
			want:      "ask",
			wantMsg:   "at or above approval threshold 70",
			wantCalls: 1,
		},
		{
			name:      "a judge deny above the floor stays a deny",
			risk:      intercept.RiskReport{Score: 95, Level: "high"},
			threshold: 30,
			judge: func() (intercept.Decision, bool) {
				return deny, true
			},
			want:      "deny",
			wantMsg:   "judge denied",
			wantCalls: 1,
		},
		{
			name:      "a judge allow above the floor is kept",
			risk:      intercept.RiskReport{Score: 40, Level: "medium"},
			threshold: 30,
			judge: func() (intercept.Decision, bool) {
				return allow, true
			},
			want:      "allow",
			wantMsg:   "judge allowed",
			wantCalls: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			judge := tt.judge
			got := riskThresholdDecision(tt.risk, tt.threshold, func() (intercept.Decision, bool) {
				calls++
				return judge()
			})
			if got.Action != tt.want {
				t.Fatalf("action = %q, want %q", got.Action, tt.want)
			}
			if !strings.Contains(got.Message, tt.wantMsg) {
				t.Fatalf("message = %q, want it to contain %q", got.Message, tt.wantMsg)
			}
			if calls != tt.wantCalls {
				t.Fatalf("judge calls = %d, want %d", calls, tt.wantCalls)
			}
		})
	}
}

// TestRiskThresholdHumanOnlyWithoutJudge is the regression for the review on
// #1173: a risk-threshold escalation with no judge configured must not be
// auto-accepted by Turbo, so it has to carry HumanOnly.
func TestRiskThresholdHumanOnlyWithoutJudge(t *testing.T) {
	risk := intercept.RiskReport{Score: 80, Level: "High"}
	got := riskThresholdDecision(risk, 50, nil)
	if got.Action != "ask" {
		t.Fatalf("action = %q, want ask", got.Action)
	}
	if !got.HumanOnly {
		t.Fatal("threshold escalation without judge must be HumanOnly so Turbo cannot auto-accept it")
	}
	got = riskThresholdDecision(risk, 50, func() (intercept.Decision, bool) {
		return intercept.Decision{}, false
	})
	if !got.HumanOnly {
		t.Fatal("threshold escalation with a non-judging judge must be HumanOnly")
	}
}
