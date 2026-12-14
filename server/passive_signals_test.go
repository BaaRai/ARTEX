package server

import (
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestExtractDeclaredSignalHostsExcludesAutoScopeAndWideCIDRs(t *testing.T) {
	grants := []db.ScopeEgress{
		{Kind: "domain", Value: "Api.Example.Test."},
		{Kind: "cidr", Value: "203.0.113.7/32"},
		{Kind: "cidr", Value: "198.51.100.0/24"}, // wide CIDR: not a single host
	}
	scopeRows := []db.TaskScope{
		{Kind: "root_domain", Domain: "app.example.test", Source: "operator"},
		{Kind: "subdomain", Domain: "cdn.thirdparty.invalid", Source: "auto"}, // target-derived: must be skipped
		{Kind: "ip", Net: "198.51.100.9/32", Source: "goal"},
		{Kind: "ip", Net: "198.51.100.10/32", Source: "auto"}, // target-derived: must be skipped
		{Kind: "root_domain", Domain: "api.example.test", Source: "operator"}, // duplicate
	}
	got := extractDeclaredSignalHosts(grants, scopeRows)
	want := []string{"api.example.test", "203.0.113.7", "app.example.test", "198.51.100.9"}
	if !slices.Equal(got, want) {
		t.Fatalf("extractDeclaredSignalHosts = %v, want %v", got, want)
	}
}
