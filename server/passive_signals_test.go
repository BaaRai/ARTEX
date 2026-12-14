package server

import (
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestExtractDeclaredSignalTargetsExcludesAutoScopeAndWideCIDRs(t *testing.T) {
	grants := []db.ScopeEgress{
		{Kind: "domain", Value: "Api.Example.Test."},
		{Kind: "cidr", Value: "203.0.113.7/32"},
		{Kind: "cidr", Value: "198.51.100.0/24"}, // wide CIDR: not a single host
	}
	scopeRows := []db.TaskScope{
		{Kind: "root_domain", Domain: "example.test", Source: "operator"},
		{Kind: "subdomain", Domain: "sub.example.test", Source: "operator"},
		{Kind: "subdomain", Domain: "cdn.thirdparty.invalid", Source: "auto"}, // target-derived: must be skipped
		{Kind: "ip", Net: "198.51.100.9/32", Source: "goal"},
		{Kind: "ip", Net: "198.51.100.10/32", Source: "auto"},                 // target-derived: must be skipped
		{Kind: "root_domain", Domain: "api.example.test", Source: "operator"}, // duplicate
	}
	got := extractDeclaredSignalTargets(grants, scopeRows)
	want := []declaredSignalTarget{
		{Host: "api.example.test", IncludeSubdomains: true},
		{Host: "203.0.113.7", IncludeSubdomains: false},
		{Host: "example.test", IncludeSubdomains: true},
		{Host: "sub.example.test", IncludeSubdomains: false},
		{Host: "198.51.100.9", IncludeSubdomains: false},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("extractDeclaredSignalTargets = %+v, want %+v", got, want)
	}
}
