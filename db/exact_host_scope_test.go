package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"testing"
)

type exactHostConnector struct{ queries []string }

func (c *exactHostConnector) Connect(context.Context) (driver.Conn, error) {
	return &exactHostConn{c: c}, nil
}
func (c *exactHostConnector) Driver() driver.Driver { return nil }

type exactHostConn struct{ c *exactHostConnector }

func (c *exactHostConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *exactHostConn) Close() error                        { return nil }
func (c *exactHostConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c *exactHostConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.c.queries = append(c.c.queries, query)
	switch {
	case strings.Contains(query, "FROM task_scope_egress"):
		return &exactHostRows{cols: []string{"kind", "value"}}, nil
	case strings.Contains(query, "SELECT CASE WHEN kind"):
		return &exactHostRows{
			cols: []string{"kind", "value"},
			rows: [][]driver.Value{{"exact_host", "API.Example.COM."}},
		}, nil
	case strings.Contains(query, "SELECT kind, COALESCE(domain,'')"):
		return &exactHostRows{
			cols: []string{"kind", "domain"},
			rows: [][]driver.Value{{"exact_host", "api.example.com"}},
		}, nil
	default:
		return &exactHostRows{cols: []string{"ok"}}, nil
	}
}

type exactHostRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *exactHostRows) Columns() []string { return r.cols }
func (r *exactHostRows) Close() error      { return nil }
func (r *exactHostRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestExactHostScopeSupport(t *testing.T) {
	if !taskScopeAllowedForTurbo(nil, "exact_host", "api.example.com", "", "", nil) {
		t.Fatal("exact_host should be allowed for Turbo when no block rules match")
	}
	block := []AssetInterceptRule{{Kind: "exact_domain", Pattern: "api.example.com", Enabled: true}}
	if taskScopeAllowedForTurbo(block, "exact_host", "api.example.com", "", "", nil) {
		t.Fatal("exact_host should be rejected by matching domain block rule")
	}

	domainGrants := []ScopeEgress{{Kind: "domain", Value: "example.com"}}
	exactGrants := []ScopeEgress{{Kind: "exact_host", Value: "api.example.com"}}
	if !grantsCoverScope(domainGrants, "exact_host", 0, "api.example.com", "", "") {
		t.Fatal("domain grant should cover exact_host child")
	}
	if !grantsCoverScope(exactGrants, "exact_host", 0, "api.example.com", "", "") {
		t.Fatal("exact_host grant should cover identical exact_host")
	}
	if grantsCoverScope(exactGrants, "exact_host", 0, "sub.api.example.com", "", "") {
		t.Fatal("exact_host grant must not cover child subdomain")
	}
	if grantsCoverScope(exactGrants, "subdomain", 0, "api.example.com", "", "") {
		t.Fatal("exact_host grant must not widen to subdomain scope")
	}

	if !scopeRowCovers(TaskScope{Kind: "root_domain", Domain: "example.com"}, TaskScope{Kind: "exact_host", Domain: "api.example.com"}) {
		t.Fatal("root_domain should cover exact_host child")
	}
	if !scopeRowCovers(TaskScope{Kind: "exact_host", Domain: "api.example.com"}, TaskScope{Kind: "exact_host", Domain: "api.example.com"}) {
		t.Fatal("exact_host should cover identical exact_host")
	}
	if scopeRowCovers(TaskScope{Kind: "exact_host", Domain: "api.example.com"}, TaskScope{Kind: "subdomain", Domain: "api.example.com"}) {
		t.Fatal("exact_host must not cover subdomain")
	}
	if !strings.Contains(declaredScopeFilter, "exact_host") || !strings.Contains(coverageScopeMatches, "exact_host") {
		t.Fatal("coverage CTE predicates must include exact_host")
	}

	conn := &exactHostConnector{}
	d := &DB{DB: sql.OpenDB(conn)}
	t.Cleanup(func() { _ = d.Close() })

	grants, err := operatorScopeGrants(d, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].Kind != "exact_host" || grants[0].Value != "api.example.com" {
		t.Fatalf("operatorScopeGrants = %+v, want [{Kind:exact_host Value:api.example.com}]", grants)
	}

	inScope, err := d.Assets().HostInDeclaredScope(1, "api.example.com")
	if err != nil || !inScope {
		t.Fatalf("HostInDeclaredScope(api.example.com) = (%v, %v), want (true, nil)", inScope, err)
	}
	inScopeSub, err := d.Assets().HostInDeclaredScope(1, "sub.api.example.com")
	if err != nil || inScopeSub {
		t.Fatalf("HostInDeclaredScope(sub.api.example.com) = (%v, %v), want (false, nil)", inScopeSub, err)
	}
}
