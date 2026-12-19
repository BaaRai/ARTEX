package db

import "testing"

func TestRetargetTemplateGoalsRewritesOldHost(t *testing.T) {
	in := []TemplateGoal{
		{Text: "Test https://old.example.test/login", VulnClass: "auth"},
		{Text: "Inspect unrelated.example host", VulnClass: "web"},
		{Text: "Check api.old.example.test too"},
	}
	got := RetargetTemplateGoals(in, "old.example.test", "new.example.test")
	if len(got) != len(in) {
		t.Fatalf("got %d goals, want %d", len(got), len(in))
	}
	if got[0].Text != "Test https://new.example.test/login" || got[0].VulnClass != "auth" {
		t.Fatalf("unexpected first goal: %+v", got[0])
	}
	if got[1].Text != "Inspect unrelated.example host" {
		t.Fatalf("unrelated goal changed: %+v", got[1])
	}
	if got[2].Text != "Check api.new.example.test too" {
		t.Fatalf("subdomain goal not rewritten: %+v", got[2])
	}
	if in[0].Text != "Test https://old.example.test/login" {
		t.Fatalf("input slice mutated: %+v", in[0])
	}
}
