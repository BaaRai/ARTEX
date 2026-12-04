package detectvalidate

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateKQLRefuses(t *testing.T) {
	bad := map[string]string{
		"workspace":                `workspace("other-ws").SecurityEvent | take 1`,
		"workspace spaced":         `WORKSPACE ( 'x' ).Syslog | count`,
		"workspace bracket":        `['workspace']('x').Syslog`,
		"app":                      `app('ai').requests`,
		"resource":                 `resource('/subscriptions/x').Heartbeat`,
		"cluster":                  `cluster('https://x.kusto.windows.net').database('d').T`,
		"database":                 `database('d').T`,
		"externaldata":             `externaldata(a:string) [h@'https://evil.example/x.csv']`,
		"externaldata bracket":     `['externaldata'](a:string) [@'x']`,
		"union star":               `union * | where a == 1`,
		"union withsource":         `union withsource=T * | count`,
		"union wildcard":           `union Sec*, Syslog | count`,
		"management":               `.show tables`,
		"management after let":     "let x = 1;\n.drop table T",
		"management leading space": "  \n  .set T <| print 1",
		"evaluate":                 `T | evaluate sql_request('Server=x','select 1')`,
		"search":                   `search "password"`,
		"find":                     `find in (T) where a == 1`,
		"set":                      `set notruncation; T | take 1`,
		"hidden by comment":        "T | where a == 1 // x\n| join (workspace('o').T) on a",
		"union paren pipe star":    `union (T | take 1), *`,
		"union isfuzzy paren star": `union isfuzzy=true (T | take 1), (U | take 1), *`,
		"union nested then star":   `union (union T), *`,
		"unterminated":             `T | where a == 'x`,
		"control":                  "T | take 1\x00",
		"empty":                    "  \n ",
		"too long":                 "T | where a == '" + strings.Repeat("a", MaxQueryBytes) + "'",
		"http_request":             `T | evaluate http_request('https://x')`,
	}
	for name, q := range bad {
		err := ValidateKQL(q)
		var re *RejectError
		if !errors.As(err, &re) {
			t.Errorf("%s: not refused (err=%v)", name, err)
			continue
		}
		if strings.Contains(err.Error(), "other-ws") || strings.Contains(err.Error(), "evil.example") {
			t.Errorf("%s: error carries query text: %v", name, err)
		}
	}
}

func TestValidateKQLAccepts(t *testing.T) {
	ok := []string{
		`W3CIISLog | where csUriStem has "/admin" and scStatus == 200`,
		`W3CIISLog | where csUriQuery contains "workspace(" and csUriStem == 'union *'`, // inside strings
		"// workspace('x') only in a comment\nSyslog | where SyslogMessage has 'a'",
		`let ws = 5; SecurityEvent | where EventID == 4625 | where Count * 2 > ws`,
		`Syslog | where Computer == "app" and Facility has "database"`, // words, not calls
		`T | project database, app, resource | where x.y == 1.5`,
		`union Syslog, SecurityEvent | count`,
		`union (T | where a * 2 > 3), U | count`,
		`CommonSecurityLog | where RequestURL matches regex @"^/a/(b|c)'?$"`,
	}
	for _, q := range ok {
		if err := ValidateKQL(q); err != nil {
			t.Errorf("refused %q: %v", q, err)
		}
	}
}
