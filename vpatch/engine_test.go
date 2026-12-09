package vpatch

import (
	"strings"
	"testing"
)

func TestSanitizeAndCheckRulesBlocksUnsafeDirectives(t *testing.T) {
	bad := []string{
		"",
		"Include /etc/passwd",
		`SecRule ARGS "@rx foo" "id:900100,phase:2,deny,exec:/bin/sh"`,
		`SecRule ARGS "@inspectFile /tmp/check.sh" "id:900101,phase:2,deny"`,
		`SecAuditLog /tmp/evil.log`,
		`# comment only with no rule`,
	}
	for _, r := range bad {
		if _, err := SanitizeAndCheckRules(r); err == nil {
			t.Errorf("expected unsafe/invalid rules to be rejected: %q", r)
		}
	}
}

func TestValidateShadowBlocksSQLiAndAllowsBenignCorpus(t *testing.T) {
	rules := `SecRule REQUEST_URI "@beginsWith /api/search" "id:900100,phase:2,chain,deny,status:403,log,msg:'Block SQLi on /api/search'"
SecRule ARGS:q "@rx (?i)(union\s+select|or\s+1=1|'\s*--)" "t:urlDecodeUni"`

	proofs := []Exchange{
		{ID: "proof-1", Method: "GET", URL: "https://shop.example.com/api/search?q=1'+OR+1=1--"},
		{ID: "proof-2", Method: "GET", URL: "https://shop.example.com/api/search?q=x+UNION+SELECT+1,2,3"},
	}
	benign := []Exchange{
		{ID: "ok-1", Method: "GET", URL: "https://shop.example.com/api/search?q=wireless+headphones"},
		{ID: "ok-2", Method: "GET", URL: "https://shop.example.com/api/search?q=coffee+maker"},
		{ID: "ok-3", Method: "GET", URL: "https://shop.example.com/api/products/42"},
	}
	corpus := BuildCorpus(benign, nil)
	if corpus.Warning != "" {
		t.Fatalf("unexpected warning when operator corpus provided: %q", corpus.Warning)
	}

	rep, err := ValidateShadow(rules, proofs, corpus)
	if err != nil {
		t.Fatalf("ValidateShadow failed: %v", err)
	}
	if !rep.Passed() {
		t.Fatalf("expected shadow validation to pass: %+v", rep)
	}
	if rep.ProofBlocked != 2 || rep.FalsePositives != 0 || rep.Tested != 3 {
		t.Fatalf("unexpected shadow counts: %+v", rep)
	}
}

func TestValidateShadowDetectsFalsePositiveOnOverbroadRule(t *testing.T) {
	overbroad := `SecRule REQUEST_URI "@beginsWith /api/search" "id:900101,phase:1,deny,status:403,msg:'Too broad'"`
	proofs := []Exchange{{ID: "p1", Method: "GET", URL: "https://shop.example.com/api/search?q=1'+OR+1=1--"}}
	corpus := BuildCorpus(nil, []Exchange{{ID: "b1", Method: "GET", URL: "https://shop.example.com/api/search?q=shoes"}})
	if !strings.Contains(corpus.Warning, "no operator HAR corpus supplied") {
		t.Fatalf("expected missing operator corpus warning, got %q", corpus.Warning)
	}

	rep, err := ValidateShadow(overbroad, proofs, corpus)
	if err != nil {
		t.Fatalf("ValidateShadow failed: %v", err)
	}
	if rep.Passed() {
		t.Fatalf("overbroad rule must fail shadow validation: %+v", rep)
	}
	if rep.FalsePositives != 1 || len(rep.FalsePositiveSamples) != 1 || rep.FalsePositiveSamples[0].ExchangeID != "b1" {
		t.Fatalf("expected 1 false positive on b1, got %+v", rep)
	}
}

func TestParseHARCorpusFiltersTargetHost(t *testing.T) {
	har := `{
	  "log": {
	    "entries": [
	      {"request": {"method": "GET", "url": "https://app.example.com/api/items?q=book", "headers": [{"name": "Accept", "value": "application/json"}]}},
	      {"request": {"method": "POST", "url": "https://app.example.com/api/cart", "headers": [{"name": "Content-Type", "value": "application/json"}], "postData": {"text": "{\"sku\":\"abc\"}"}}},
	      {"request": {"method": "GET", "url": "https://cdn.other.com/logo.png", "headers": []}}
	    ]
	  }
	}`
	ex, err := ParseHARCorpus([]byte(har), "app.example.com", 10)
	if err != nil {
		t.Fatalf("ParseHARCorpus failed: %v", err)
	}
	if len(ex) != 2 {
		t.Fatalf("expected 2 entries for app.example.com, got %d: %+v", len(ex), ex)
	}
	if ex[1].Method != "POST" || string(ex[1].Body) != `{"sku":"abc"}` {
		t.Fatalf("unexpected POST body: %+v", ex[1])
	}
}
