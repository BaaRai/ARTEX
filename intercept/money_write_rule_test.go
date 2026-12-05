package intercept

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Onda 7 T4 ordering pin: the money-write ask (priority 75) sits BELOW the
// destructive/exfil denies (80/100) — a money call carrying a destructive verb
// still denies first — while a plain money-path mutation asks instead of
// firing silently. Non-money input matches nothing.
func TestMoneyWriteRuleOrdering(t *testing.T) {
	money := db.InterceptRule{ID: 500, Name: "[built-in] money write", Enabled: true, Priority: 75,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: db.MoneyWritePattern, Action: "ask"}
	destruct := db.InterceptRule{ID: 501, Name: "[built-in] Destructive system commands", Enabled: true, Priority: 100,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `(?i)\brm\s+(-[a-z]*[rf][a-z]*\s+)`, Action: "deny"}
	ic := New(nil)
	// SetRulesForTest installs rules IN THE GIVEN ORDER (the doc contract is
	// "in priority order" — production loads them priority-DESC from the db),
	// so the deny(100) goes first, exactly like the loaded cache would.
	ic.SetRulesForTest([]db.InterceptRule{destruct, money})

	bash := func(cmd string) []byte {
		b, _ := json.Marshal(map[string]string{"command": cmd})
		return b
	}

	if dec, ok := ic.Match("Bash", bash(`curl -X POST 'http://t/api/bet?amount=25'`)); !ok || dec.Action != "ask" || dec.RuleID != 500 {
		t.Errorf("plain money write: %+v ok=%v; want ask from rule 500", dec, ok)
	}
	if dec, ok := ic.Match("Bash", bash(`curl -X POST 'http://t/wallet/deposit?amount=50' && rm -rf /data`)); !ok || dec.Action != "deny" || dec.RuleID != 501 {
		t.Errorf("money+destructive: %+v ok=%v; want the deny (100) to win over the ask (75)", dec, ok)
	}
	if dec, ok := ic.Match("Bash", bash(`nmap -p80 10.0.0.1`)); ok && (dec.Action == "ask" || dec.RuleID == 500) {
		t.Errorf("non-money input: %+v ok=%v; want no money match", dec, ok)
	}
}
