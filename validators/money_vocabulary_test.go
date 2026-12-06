package validators

import "testing"

// Onda 13 — the probe vocabulary and db.moneyAmountParams move together: a
// broker/exchange target carries its money in slippage/payout/spread/shares/
// units params, and a miner in payout/cost. Before the widening both reported
// "no amount-like parameter" and handed the verdict to the LLM judge.
func TestMoneyParamVocabulary(t *testing.T) {
	yes := []string{
		"amount", "AMOUNT", "value", "values", "price", "prices", "quantity", "quantities",
		"qty", "total", "sum", "fee", "fees", "rate", "deposit", "deposits", "withdrawal",
		"topup", "credit", "debit", "slippage", "spread", "payout", "shares", "units",
		"lots", "cost", "balance",
	}
	no := []string{
		"page", "limit", "status", "sort", "id", "symbol", "order_id", "", "amountx", "xamount",
	}
	for _, p := range yes {
		if !moneyParamRe.MatchString(p) {
			t.Errorf("moneyParamRe rejected %q — the probe would skip it", p)
		}
	}
	for _, p := range no {
		if moneyParamRe.MatchString(p) {
			t.Errorf("moneyParamRe accepted %q — paging/identity params must stay silent", p)
		}
	}
}
