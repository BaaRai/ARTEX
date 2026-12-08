package db

import (
	"testing"
)

// TestGoalGrantsScope pins the narrow shape of the auto-approve rule: a task
// goal approves exactly the target it names, never a wider or sibling scope.
func TestGoalGrantsScope(t *testing.T) {
	cases := []struct {
		name  string
		goal  string
		scope TaskScope
		want  bool
	}{
		{
			name:  "goal names the exact host ip",
			goal:  "find bugs in 14.139.159.176 rce anything",
			scope: TaskScope{Kind: "ip", Net: "14.139.159.176/32"},
			want:  true,
		},
		{
			name:  "goal names it as a url",
			goal:  "audit https://60.12.32.169/index.php/home thoroughly",
			scope: TaskScope{Kind: "ip", Net: "60.12.32.169/32"},
			want:  true,
		},
		{
			name:  "goal names a different host",
			goal:  "find bugs in 14.139.159.176",
			scope: TaskScope{Kind: "ip", Net: "202.28.38.93/32"},
			want:  false,
		},
		{
			name:  "goal names a wider range that contains the host",
			goal:  "scan 10.0.0.0/24 for rce",
			scope: TaskScope{Kind: "ip", Net: "10.0.0.7/32"},
			want:  true,
		},
		{
			name:  "goal names a narrower range, candidate is wider",
			goal:  "scan 10.0.0.7/32 for rce",
			scope: TaskScope{Kind: "cidr", Net: "10.0.0.0/24"},
			want:  false,
		},
		{
			name:  "goal names the domain",
			goal:  "find bugs in https://k15.org hack the box",
			scope: TaskScope{Kind: "root_domain", Domain: "k15.org"},
			want:  true,
		},
		{
			name:  "goal names a parent domain",
			goal:  "pentest example.com thoroughly",
			scope: TaskScope{Kind: "subdomain", Domain: "api.example.com"},
			want:  true,
		},
		{
			name:  "goal names an unrelated domain",
			goal:  "pentest example.com",
			scope: TaskScope{Kind: "root_domain", Domain: "k15.org"},
			want:  false,
		},
		{
			name:  "company scope is never auto-approved",
			goal:  "pentest example.com",
			scope: TaskScope{Kind: "company", CompanyID: ptrInt64(3)},
			want:  false,
		},
		{
			name:  "keyword scope is never auto-approved",
			goal:  "pentest example.com",
			scope: TaskScope{Kind: "keyword", Value: "example"},
			want:  false,
		},
		{
			name:  "empty goal approves nothing",
			goal:  "",
			scope: TaskScope{Kind: "ip", Net: "14.139.159.176/32"},
			want:  false,
		},
		{
			name:  "sibling ip in a range the goal did not name",
			goal:  "scan 10.0.0.7/32 for rce",
			scope: TaskScope{Kind: "ip", Net: "10.0.0.8/32"},
			want:  false,
		},
		{
			name:  "ipv6 host named in goal",
			goal:  "audit 2606:4700::1111 dns",
			scope: TaskScope{Kind: "ip", Net: "2606:4700::1111/128"},
			want:  true,
		},
		{
			name:  "trailing comma and period are tolerated",
			goal:  "test 45.79.124.194, then report.",
			scope: TaskScope{Kind: "ip", Net: "45.79.124.194/32"},
			want:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := goalGrantsScope(tc.goal, tc.scope)
			if got != tc.want {
				t.Fatalf("goalGrantsScope(%q, %+v) = %v, want %v", tc.goal, tc.scope, got, tc.want)
			}
		})
	}
}

// TestScopePolicyNeverApprovesOutsideGoal guards the widening boundary: no
// scope kind may be approved when the goal makes no mention of it.
func TestScopePolicyNeverApprovesOutsideGoal(t *testing.T) {
	scopes := []TaskScope{
		{Kind: "ip", Net: "14.139.159.176/32"},
		{Kind: "cidr", Net: "10.0.0.0/24"},
		{Kind: "root_domain", Domain: "k15.org"},
		{Kind: "subdomain", Domain: "api.k15.org"},
		{Kind: "company", CompanyID: ptrInt64(1)},
		{Kind: "icp", Value: "12345"},
		{Kind: "keyword", Value: "foo"},
	}
	for _, s := range scopes {
		got, matched := goalGrantsScope("pentest somethingelse.net", s)
		if got {
			t.Fatalf("scope %+v was approved by an unrelated goal (matched %q)", s, matched)
		}
	}
}

func ptrInt64(v int64) *int64 { return &v }
