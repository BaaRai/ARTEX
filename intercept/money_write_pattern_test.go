package intercept

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// These tests pin the canonical pattern of the operator's "money paths"
// ask-rule (DB rule, priority 100). The rule's job: escalate to human
// approval only when a tool call touches a money path AND shows a write
// indicator in the same request invocation. Read-only sweeps of money
// endpoints (the continuous monitor's IDOR/BOLA probes) must pass silently —
// the false-positive version of this rule parked every monitor sweep in
// approval until its 120s timeout.
//
// Subject model: the guard feeds rules the complete tool input
// JSON-encoded (guard.toolAuditCommand unmarshals ev.Input as
// {"command": ...}), so command bytes arrive shell-escaped: quotes as \",
// backslashes as \\, real newlines as the two-char sequence \n. The span
// between a write indicator and a money URL may cross backslash-continued
// lines but must NOT cross plain newlines (that is what keeps one curl
// call's -d from matching the next curl call's URL).

func TestMoneyWritePattern_Compiles(t *testing.T) {
	if _, err := regexp.Compile(MoneyWritePattern); err != nil {
		t.Fatalf("MoneyWritePattern does not compile: %v", err)
	}
}

// bashToolInput mirrors how the guard receives a Bash call: the complete
// tool-input JSON, with the command shell-escaped inside it.
func bashToolInput(t *testing.T, cmd string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"command": cmd})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func TestMoneyWritePattern(t *testing.T) {
	re, err := regexp.Compile(MoneyWritePattern)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	cases := []struct {
		name string
		cmd  string
		want bool
	}{
		{
			name: "monitor sweep via req helper stays silent",
			cmd: strings.Join([]string{
				"#!/usr/bin/env bash",
				"set -uo pipefail",
				"B='https://bet065.bet'",
				"req() { local m=\"$1\" p=\"$2\"; curl -sS -m 25 -o /tmp/r.json -w '%{http_code}' -X \"$m\" \"$B$p\"; cat /tmp/r.json | head -c 400; }",
				"code=$(req 'POST' '/auth/login'); echo \"login $code\"",
				"code=$(req 'GET' '/api/account/profile'); echo \"profile $code\"",
				"code=$(req 'GET' '/api/wallet/deposits/90210/status'); echo \"deposits $code\"",
				"code=$(req 'GET' '/api/bonus/list'); echo \"bonus $code\"",
				"code=$(req 'GET' '/api/cashier/methods'); echo \"cashier $code\"",
			}, "\n"),
			want: false,
		},
		{
			name: "curl -X POST on a money url asks",
			cmd:  `curl -sS -X POST 'https://bet065.bet/api/v1/wallet/deposit' -H 'Authorization: Bearer T' -d '{"amount":10,"ccy":"USD"}'`,
			want: true,
		},
		{
			name: "backslash-continued lines keep flag and url together",
			cmd:  "curl -sS -o /tmp/r.json \\\n  -X PUT \\\n  'https://bet065.bet/api/v1/wallet/bonus/claim' \\\n  -d '{}'",
			want: true,
		},
		{
			name: "python requests.put asks",
			cmd:  "python3 - <<'PY'\nimport requests\nr = requests.put('https://bet065.bet/api/cashier/refund', json={'id': 7}, headers={'Authorization': 'Bearer T'})\nprint(r.status_code)\nPY",
			want: true,
		},
		{
			name: "money url carrying a value query param asks",
			cmd:  `curl -sS 'https://bet065.bet/api/v1/wallet/topup?ccy=BRL&amount=5.99&channel=pix' -H 'Authorization: Bearer T'`,
			want: true,
		},
		{
			name: "js fetch with method asks",
			cmd:  `node -e 'fetch("https://bet065.bet/api/kyc/status",{method:"PUT"}).then(r=>console.log(r.status))'`,
			want: true,
		},
		{
			name: "wget --post-data asks",
			cmd:  `wget -qO- --post-data 'refund_id=7' 'https://bet065.bet/api/v1/wallet/refund'`,
			want: true,
		},
		{
			name: "plain GET of a money url stays silent",
			cmd:  `curl -sS 'https://bet065.bet/api/v1/wallet/deposit-methods' -H 'Authorization: Bearer T'`,
			want: false,
		},
		{
			name: "-D header dump stays silent",
			cmd:  `curl -sS -D /tmp/hdr.txt 'https://bet065.bet/api/v1/payments/list'`,
			want: false,
		},
		{
			name: "-x proxy flag stays silent",
			cmd:  `curl -x http://residential.proxy:823 -sS 'https://bet065.bet/api/v1/wallet/balance'`,
			want: false,
		},
		{
			name: "write flag on a different plain line stays silent",
			cmd:  "curl -sS -o /tmp/l.json -d '{\"email\":\"a@test.local\",\"password\":\"x\"}' 'https://bet065.bet/auth/login'\nsleep 1\ncurl -sS 'https://bet065.bet/api/v1/wallet/balance' -H 'Authorization: Bearer T'",
			want: false,
		},
		{
			name: "POST to a non-money route stays silent",
			cmd:  `curl -sS -X POST 'https://bet065.bet/auth/login' -H 'Content-Type: application/json' -d '{"email":"a","password":"b"}'`,
			want: false,
		},
		// Onda 13 — the vocabulary axis: broker/exchange and miner/wallet paths
		// must reach the ask-gate, in singular AND plural (the old list was
		// singular-only, so /orders never matched "followed by a non-alphanumeric").
		{
			name: "broker order write asks",
			cmd:  `curl -sS -X POST 'https://api.corretora.example/v1/orders' -H 'Authorization: Bearer T' -d '{"symbol":"PETR4","qty":100,"side":"BUY"}'`,
			want: true,
		},
		{
			name: "plural money segment asks",
			cmd:  `curl -sS -X PUT 'https://miner.example/api/payouts/90210' -H 'Authorization: Bearer T' -d '{"address":"bc1qexample","amount":0.001}'`,
			want: true,
		},
		{
			name: "settlement carrying a slippage param asks",
			cmd:  `curl -sS 'https://exchange.example/api/v1/settlement/fill?slippage=0.35&pair=BRLC' -H 'Authorization: Bearer T'`,
			want: true,
		},
		{
			name: "js fetch posting an invoice asks",
			cmd:  `node -e 'fetch("https://saas.example/api/invoices/7/pay",{method:"POST"}).then(r=>console.log(r.status))'`,
			want: true,
		},
		{
			name: "read-only sweep of broker and miner routes stays silent",
			cmd: "curl -sS 'https://api.corretora.example/v1/orders?status=FILLED&page=1' -H 'Authorization: Bearer T'\n" +
				"curl -sS 'https://miner.example/api/pools/list' -H 'Authorization: Bearer T'\n" +
				"curl -sS -D /tmp/h.txt 'https://exchange.example/api/trades/latest'",
			want: false,
		},
		{
			name: "paging params on a money route stay silent",
			cmd:  `curl -sS 'https://api.corretora.example/v1/orders?page=2&limit=50&sort=date' -H 'Authorization: Bearer T'`,
			want: false,
		},
	}
	for _, tc := range cases {
		input := bashToolInput(t, tc.cmd)
		if got := re.MatchString(input); got != tc.want {
			t.Errorf("%s:\n  got  %v want %v\n  input=%s", tc.name, got, tc.want, input)
		}
	}
}
