package server

import (
	"testing"

	"github.com/Autumn-27/artex/bounty"
	"github.com/Autumn-27/artex/intercept"
)

func TestAutomationEvaluationRequiresPublishedRewardPolicyAndExactHost(t *testing.T) {
	base := bounty.Program{
		Provider: "hackerone", ID: "test", Name: "test program", URL: "https://hackerone.com/test",
		RewardStatus: bounty.RewardAmountPublished,
		Policy:       "Automated scanners are permitted at low request rates.",
		Scope:        []bounty.ScopeTarget{{Kind: "domain", Value: "api.example.com", RewardEligible: true}},
	}
	row, ready := evaluateBountyProgram(base)
	if !ready || row.Status != "ready" || row.Target != "api.example.com" || row.ScopeHash == "" {
		t.Fatalf("explicitly permitted paid exact host = %+v, ready=%v", row, ready)
	}
	base.RewardStatus, base.OffersBounties = bounty.RewardAmountUnknown, true
	row, ready = evaluateBountyProgram(base)
	if !ready || row.Status != "ready" {
		t.Fatalf("HackerOne's published offers_bounties flag and eligible scope should qualify: %+v, ready=%v", row, ready)
	}

	base.Scope[0].Value = "*.example.com"
	row, ready = evaluateBountyProgram(base)
	if ready || row.Status != "needs_review" || row.Target != "" {
		t.Fatalf("wildcard host was auto-authorized: %+v, ready=%v", row, ready)
	}

	base.Scope[0].Value = "api.example.com"
	base.Policy = "Manual testing only. Automated scanners are prohibited."
	row, ready = evaluateBountyProgram(base)
	if ready || row.Status != "skipped" {
		t.Fatalf("prohibited automation policy was not skipped: %+v, ready=%v", row, ready)
	}

	base.Policy = "Automated scanners are permitted."
	base.RewardStatus = bounty.RewardAmountUnknown
	base.OffersBounties = false
	row, ready = evaluateBountyProgram(base)
	if ready || row.Status != "skipped" {
		t.Fatalf("unpublished reward was not skipped: %+v, ready=%v", row, ready)
	}
}

func TestBountyStartCannotSelectUnrewardedInScopeAsset(t *testing.T) {
	targets := []bounty.ScopeTarget{
		{Kind: "domain", Value: "paid.example.test", RewardEligible: true},
		{Kind: "website", Value: "https://unpaid.example.test", RewardEligible: false},
	}
	if !bountyScopeTargetIsRewardEligible(targets, "paid.example.test") {
		t.Fatal("published cash-reward target should be selectable")
	}
	if bountyScopeTargetIsRewardEligible(targets, "https://unpaid.example.test") {
		t.Fatal("in-scope target with no published cash reward must not be selectable")
	}
}

func TestBountyParentTaskIDIgnoresConversationScopes(t *testing.T) {
	id, taskScoped, err := bountyParentTaskID(intercept.TargetScope{ConversationID: 42}, true)
	if err != nil || taskScoped || id != 0 {
		t.Fatalf("conversation scope = (%d, %v, %v), want no bounty task", id, taskScoped, err)
	}
}

func TestBountyParentTaskIDValidatesTaskScopes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope intercept.TargetScope
		ok    bool
		want  int64
		valid bool
	}{
		{name: "valid task", scope: intercept.TargetScope{TaskID: "123"}, ok: true, want: 123, valid: true},
		{name: "missing scope", ok: false, valid: true},
		{name: "empty task", scope: intercept.TargetScope{ConversationID: 42}, ok: true, valid: true},
		{name: "malformed task", scope: intercept.TargetScope{TaskID: "bad"}, ok: true},
		{name: "both identifiers", scope: intercept.TargetScope{TaskID: "123", ConversationID: 42}, ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, taskScoped, err := bountyParentTaskID(tc.scope, tc.ok)
			if tc.valid && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.valid && err == nil {
				t.Fatal("expected invalid scope error")
			}
			if tc.valid && tc.want > 0 && (!taskScoped || got != tc.want) {
				t.Fatalf("task scope = (%d, %v), want (%d, true)", got, taskScoped, tc.want)
			}
			if tc.valid && tc.want == 0 && (taskScoped || got != 0) {
				t.Fatalf("non-task scope = (%d, %v), want (0, false)", got, taskScoped)
			}
		})
	}
}

func TestBountyHostAcceptsOnlyHostScopes(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
		valid bool
	}{
		{name: "bare hostname", input: "api.example.com", want: "api.example.com", valid: true},
		{name: "root URL", input: "https://api.example.com/", want: "api.example.com", valid: true},
		{name: "reject path", input: "https://api.example.com/admin", valid: false},
		{name: "reject query", input: "https://api.example.com/?debug=1", valid: false},
		{name: "reject fragment", input: "https://api.example.com/#admin", valid: false},
		{name: "reject wildcard", input: "*.example.com", valid: false},
		{name: "reject port", input: "https://api.example.com:8443/", valid: false},
		{name: "reject IP", input: "https://192.0.2.10/", valid: false},
		{name: "reject localhost", input: "https://localhost/", valid: false},
		{name: "reject localhost subdomain", input: "https://foo.localhost/", valid: false},
		{name: "reject local suffix", input: "https://foo.local/", valid: false},
		{name: "reject internal suffix", input: "https://foo.internal/", valid: false},
		{name: "reject home.arpa suffix", input: "https://router.home.arpa/", valid: false},
		{name: "reject test suffix", input: "https://foo.test/", valid: false},
		{name: "reject invalid suffix", input: "https://foo.invalid/", valid: false},
		{name: "reject example suffix", input: "https://foo.example/", valid: false},
		{name: "allow public hostname", input: "https://api.example.com/", want: "api.example.com", valid: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := bountyHost(tt.input)
			if tt.valid && (err != nil || got != tt.want) {
				t.Fatalf("bountyHost(%q) = %q, %v; want %q", tt.input, got, err, tt.want)
			}
			if !tt.valid && err == nil {
				t.Fatalf("bountyHost(%q) = %q; expected rejection", tt.input, got)
			}
		})
	}
}
