package bounty

import (
	"encoding/json"
	"testing"
)

func TestNormalizeHackerOneProgramsKeepsOnlyOpenPublicCashBounties(t *testing.T) {
	var payload hackerOneProgramList
	err := json.Unmarshal([]byte(`{"data":[
		{"id":"1","type":"program","attributes":{"handle":"cash","name":"Cash","currency":"usd","policy":"Rules","submission_state":"open","state":"public_mode","offers_bounties":true,"open_scope":true}},
		{"id":"2","type":"program","attributes":{"handle":"vdp","name":"VDP","currency":"usd","submission_state":"open","state":"public_mode","offers_bounties":false,"open_scope":true}},
		{"id":"3","type":"program","attributes":{"handle":"private","name":"Private","currency":"usd","submission_state":"open","state":"private_mode","offers_bounties":true,"open_scope":true}},
		{"id":"4","type":"program","attributes":{"handle":"closed","name":"Closed","currency":"usd","submission_state":"closed","state":"public_mode","offers_bounties":true,"open_scope":true}}
	],"links":{}}`), &payload)
	if err != nil {
		t.Fatal(err)
	}
	got := normalizeHackerOnePrograms(payload)
	if len(got) != 1 || got[0].ID != "cash" || got[0].RewardCurrency != "USD" || got[0].RewardStatus != RewardAmountUnknown {
		t.Fatalf("normalized programs = %#v", got)
	}
}

func TestNormalizeBugcrowdProgramsRequiresOpenEngagementAndPositiveCashRange(t *testing.T) {
	var payload bugcrowdScope
	err := json.Unmarshal([]byte(`{
		"engagement_id":"eng-1","last_updated_at":"2026-11-01T00:00:00Z",
		"in_scope":[
		 {"type":"domain","value":"app.example.test","description":"web","reward_range":{"p1":{"min_cents":10000,"max_cents":50000},"p2":{"min_cents":0,"max_cents":0}}},
		 {"type":"website","value":"https://www.example.test","reward_range":{"p1":{"min_cents":0,"max_cents":0}}}
		],"out_of_scope":[{"type":"domain","value":"admin.example.test","reason":"excluded"}]
	}`), &payload)
	if err != nil {
		t.Fatal(err)
	}
	eng := bugcrowdEngagement{ID: "eng-1", Type: "engagement", Attributes: bugcrowdEngagementAttributes{Name: "Example", State: "in_progress", EngagementType: "bug_bounty"}}
	got, ok := normalizeBugcrowdEngagement(eng, payload)
	if !ok {
		t.Fatal("expected cash bounty engagement to be eligible")
	}
	if got.RewardStatus != RewardAmountPublished || got.RewardCurrency != "USD" || got.MinRewardCents != 10000 || got.MaxRewardCents != 50000 || len(got.Scope) != 2 || len(got.Exclusions) != 1 {
		t.Fatalf("normalized engagement = %#v", got)
	}
	if !got.Scope[0].RewardEligible || got.Scope[1].RewardEligible {
		t.Fatalf("per-target reward eligibility = [%v, %v], want [true, false]", got.Scope[0].RewardEligible, got.Scope[1].RewardEligible)
	}
	eng.Attributes.State = "paused"
	if _, ok := normalizeBugcrowdEngagement(eng, payload); ok {
		t.Fatal("paused engagement should not be eligible")
	}
}

func TestSortByRewardUsesCashAmountThenName(t *testing.T) {
	items := []Program{
		{Provider: "hackerone", ID: "a", Name: "A", RewardStatus: RewardAmountUnknown},
		{Provider: "bugcrowd", ID: "b", Name: "B", RewardStatus: RewardAmountPublished, MinRewardCents: 1000},
		{Provider: "bugcrowd", ID: "c", Name: "C", RewardStatus: RewardAmountPublished, MinRewardCents: 5000},
	}
	sortPrograms(items)
	if items[0].ID != "c" || items[1].ID != "b" || items[2].ID != "a" {
		t.Fatalf("sorted order = %#v", items)
	}
}
