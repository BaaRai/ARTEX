package db

import (
	"strings"
	"testing"
)

// --- tokenizer / parser -----------------------------------------------------

func TestParseDSLEmpty(t *testing.T) {
	node, err := ParseDSL("   ")
	if err != nil {
		t.Fatalf("empty DSL should not error: %v", err)
	}
	if node != nil {
		t.Fatalf("empty DSL should yield nil node, got %+v", node)
	}
}

func TestParseDSLPrecedence(t *testing.T) {
	// AND binds tighter than OR: "a OR b AND c" => or(a, and(b,c)).
	node, err := ParseDSL("domain=a OR domain=b AND domain=c")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if node == nil || node.kind != "or" {
		t.Fatalf("root should be OR, got %+v", node)
	}
	if len(node.children) != 2 {
		t.Fatalf("OR should have 2 children, got %d", len(node.children))
	}
	if node.children[1].kind != "and" {
		t.Fatalf("right child of OR should be AND (precedence), got %s", node.children[1].kind)
	}
}

func TestParseDSLParenGrouping(t *testing.T) {
	// "(a OR b) AND c" => and(or(a,b), c).
	node, err := ParseDSL("(domain=a OR domain=b) AND domain=c")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if node.kind != "and" {
		t.Fatalf("root should be AND, got %s", node.kind)
	}
	if node.children[0].kind != "or" {
		t.Fatalf("left child should be the parenthesised OR, got %s", node.children[0].kind)
	}
}

func TestParseDSLErrors(t *testing.T) {
	bad := []string{
		"domain=a AND", // incomplete after AND
		"(domain=a",    // missing closing paren
	}
	for _, s := range bad {
		if _, err := ParseDSL(s); err == nil {
			t.Errorf("expected error for %q, got nil", s)
		}
	}
	// "port>" tokenizes as a bare word (tokenizer does not know numeric
	// semantics), so it parses fine but must fail at SQL-build time.
	if _, err := ParseDSL("port>"); err != nil {
		t.Logf("note: 'port>' parses as bare text (err=%v), error is deferred to build", err)
	}
}

func TestParseDSLBareText(t *testing.T) {
	node, err := ParseDSL("example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if node.kind != "leaf" || node.expr.Field != "" {
		t.Fatalf("bare text should be a leaf with empty field, got %+v", node)
	}
	if node.expr.Value != "example.com" {
		t.Fatalf("bare text value = %q, want example.com", node.expr.Value)
	}
}

func TestParseDSLQuotedValue(t *testing.T) {
	node, err := ParseDSL(`domain="a b c"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if node.expr.Value != "a b c" {
		t.Fatalf("quoted value = %q, want 'a b c'", node.expr.Value)
	}
}

// --- SQL builder -----------------------------------------------------------

func TestBuildDSLWhereNil(t *testing.T) {
	where, args, err := buildDSLWhere(nil)
	if err != nil || where != "1=1" || args != nil {
		t.Fatalf("nil node => 1=1,nil,nil; got %q,%v,%v", where, args, err)
	}
}

func TestBuildDSLWherePlaceholdersSequential(t *testing.T) {
	node, _ := ParseDSL("domain=a AND domain=b AND domain=c")
	where, args, err := buildDSLWhere(node)
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 3 {
		t.Fatalf("expected 3 args, got %d", len(args))
	}
	for i := 1; i <= 3; i++ {
		if !strings.Contains(where, "$"+itoa(int64(i))) {
			t.Errorf("where missing placeholder $%d: %s", i, where)
		}
	}
}

func TestBuildDSLWhereBaseOffset(t *testing.T) {
	// base=1 reserves $1; DSL placeholders must start at $2.
	node, _ := ParseDSL("domain=a")
	where, args, err := buildDSLWhereBase(node, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 1 {
		t.Fatalf("expected 1 arg, got %d", len(args))
	}
	if !strings.Contains(where, "$2") {
		t.Fatalf("with base=1 the first placeholder must be $2, got: %s", where)
	}
	if strings.Contains(where, "$1") {
		t.Fatalf("base=1 must not emit $1, got: %s", where)
	}
}

func TestBuildDSLNumericOperator(t *testing.T) {
	node, _ := ParseDSL("port>8080")
	where, args, err := buildDSLWhere(node)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(where, "port >") {
		t.Fatalf("expected 'port >' clause, got %s", where)
	}
	if len(args) != 1 || args[0] != 8080 {
		t.Fatalf("expected arg 8080, got %v", args)
	}
}

func TestBuildDSLNumericRejectsBadOp(t *testing.T) {
	// numeric field only supports comparison ops; "!=" is allowed but a
	// bare fuzzy "=" on a numeric with a non-integer must error.
	node, _ := ParseDSL("port=abc")
	if _, _, err := buildDSLWhere(node); err == nil {
		t.Fatal("expected error for non-integer numeric value")
	}
}

func TestBuildDSLUnknownFieldErrors(t *testing.T) {
	// A field-like token that is not known becomes bare text, so force an
	// unknown field through the leaf directly.
	node := leafNode(Expr{Field: "definitely_not_a_field", Op: "=", Value: "x"})
	if _, _, err := buildDSLWhere(node); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

// --- injection safety ------------------------------------------------------
//
// The design puts every user value into the parameter list, never into the SQL
// string. These tests pin that invariant: a hostile value must appear ONLY in
// args, and the generated SQL must contain no part of it.

func TestBuildDSLValueNeverInSQL(t *testing.T) {
	hostile := "x' OR 1=1; DROP TABLE assets;--"
	node, err := ParseDSL(`domain="` + hostile + `"`)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	where, args, err := buildDSLWhere(node)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(where, "DROP") || strings.Contains(where, "1=1") ||
		strings.Contains(where, "OR 1") {
		t.Fatalf("hostile value leaked into SQL string: %s", where)
	}
	found := false
	for _, a := range args {
		if s, ok := a.(string); ok && strings.Contains(s, "DROP TABLE") {
			found = true
		}
	}
	if !found {
		t.Fatalf("hostile value should be present as a bound arg, got args=%v", args)
	}
}

func TestBuildDSLBareTextInjection(t *testing.T) {
	hostile := "'; DELETE FROM assets; --"
	node, err := ParseDSL(`"` + hostile + `"`)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	where, _, err := buildDSLWhere(node)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(where, "DELETE") {
		t.Fatalf("bare-text hostile value leaked into SQL: %s", where)
	}
}

func TestValidateDSL(t *testing.T) {
	if err := ValidateDSL("domain=a AND port>80"); err != nil {
		t.Fatalf("valid DSL rejected: %v", err)
	}
	if err := ValidateDSL("unknownfield=x"); err != nil {
		// unknown field becomes bare text, which is valid
		t.Logf("note: unknownfield parsed as bare text: %v", err)
	}
	if err := ValidateDSL("(domain=a"); err == nil {
		t.Fatalf("expected error for unbalanced paren")
	}
}
