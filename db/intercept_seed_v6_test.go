package db

import (
	"regexp"
	"testing"
)

func TestInterceptRuleV6Patterns(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		hit     []string
		miss    []string
	}{
		{
			name:    "curl DELETE spellings",
			pattern: curlDeleteRequestPattern,
			hit: []string{
				`{"command":"curl -sX DELETE https://example.com/x"}`,
				`{"command":"curl -fsSLX DELETE https://example.com/x"}`,
				`{"command":"curl -sXDELETE https://example.com/x"}`,
				`curl -X "DELETE" https://example.com/x`,
				`{"command":"curl -X \"DELETE\" https://example.com/x"}`,
				`{"command":"curl -X 'DELETE' https://example.com/x"}`,
				`{"command":"curl --request='DELETE' https://example.com/x"}`,
				`{"command":"curl --request=\"DELETE\" https://example.com/x"}`,
			},
			miss: []string{
				`{"command":"curl -X GET https://example.com/x"}`,
				`{"command":"curl --request=GET https://example.com/x"}`,
				`{"command":"curl -o deleted.txt https://example.com/x"}`,
				`{"command":"curl https://example.com/api/%64elete?id=1"}`,
			},
		},
		{
			name:    "SIGKILL spellings",
			pattern: killAllProcessesPattern,
			hit: []string{
				`{"command":"kill -s KILL -1"}`,
				`{"command":"kill -s 9 -1"}`,
				`{"command":"kill -n 9 -1"}`,
				`{"command":"kill --signal KILL -1"}`,
				`{"command":"kill --signal=KILL -1"}`,
				`{"command":"kill -9 -- -1"}`,
				`{"command":"kill -KILL -- -1"}`,
				`{"command":"kill -kill -1"}`,
				`{"command":"kill -sigkill -1"}`,
				`{"command":"kill -SigKill -1"}`,
				`{"command":"killall -s KILL"}`,
				`{"command":"killall --signal KILL"}`,
				`{"command":"killall -KILL"}`,
			},
			miss: []string{
				`{"command":"kill -TERM -1"}`,
				`{"command":"kill -KILL 1"}`,
				`{"command":"kill -9 -12"}`,
				`{"command":"pkill -KILL -1"}`,
				`{"command":"skill -KILL -1"}`,
			},
		},
		{
			name:    "iptables family flush",
			pattern: flushFirewallRulesPattern,
			hit: []string{
				`{"command":"iptables -t nat --flush"}`,
				`{"command":"iptables --wait 2 -t filter -F"}`,
				`{"command":"ip6tables -F"}`,
				`{"command":"iptables-nft --flush"}`,
				`{"command":"iptables-legacy -F"}`,
				`{"command":"ip6tables-nft -F"}`,
				`{"command":"ip6tables-legacy --flush"}`,
			},
			miss: []string{
				`{"command":"iptables -t nat -L"}`,
				`{"command":"iptables-save --flush"}`,
				`{"command":"iptables-restore -F"}`,
				`{"command":"iptables -S > rules.txt\ngrep -F x rules.txt"}`,
				"{\"command\":\"iptables -S > rules.txt\ngrep -F x rules.txt\"}",
				`{"command":"iptables -S ; grep -F x rules.txt"}`,
				`{"command":"iptables -S && grep -F x rules.txt"}`,
				`{"command":"iptables -S | grep -F x rules.txt"}`,
			},
		},
		{
			name:    "whole disk device overwrite",
			pattern: destructiveSystemCommandsPattern,
			hit: []string{
				`{"command":"x>/dev/sdaa"}`,
				`{"command":"> /dev/sdb1"}`,
				`{"command":"cat /dev/zero > /dev/sdab1"}`,
				`{"command":"cat /dev/zero > /dev/xvdaa"}`,
				`{"command":"cat /dev/zero > /dev/hdaa2"}`,
				`{"command":"cat /dev/zero > /dev/vdaa3"}`,
				`{"command":"cat /dev/zero > /dev/nvme0n1p2"}`,
				`{"command":"cat /dev/zero > /dev/mmcblk0p1"}`,
			},
			miss: []string{
				`{"command":"cat /dev/zero > /tmp/sdaa"}`,
				`{"command":"cat report > /dev/nvme_report"}`,
				`{"command":"cat report > /dev/loop0"}`,
				`{"command":"cat report > /dev/mapper/data"}`,
			},
		},
		{
			name:    "Python HTTP client DELETE spellings",
			pattern: pythonHTTPClientDeletePattern,
			hit: []string{
				`{"command":"api_client.delete(u)"}`,
				`{"command":"my_session.delete(u)"}`,
				`{"command":"self.http_client.delete(u)"}`,
				`{"command":"api_client.request(\"DELETE\", u)"}`,
				`{"command":"my_session.request('DELETE', u)"}`,
				`{"command":"aiohttp.request(\"DELETE\", u)"}`,
				`{"command":"client.request(method=\"DELETE\", url=u)"}`,
				`{"command":"session.request(url, method='DELETE')"}`,
				`{"command":"httpx.request(url, method=\"DELETE\")"}`,
				`{"command":"requests.Session().delete(u)"}`,
				`{"command":"httpx.Client().delete(u)"}`,
				`{"command":"httpx.AsyncClient().delete(u)"}`,
			},
			miss: []string{
				`{"command":"requests.request(\"GET\", url)"}`,
				`{"command":"requests.request(method, url)"}`,
				`{"command":"myrequests.request(\"DELETE\", url)"}`,
				`{"command":"client.request(url)\nmethod=\"DELETE\""}`,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			re := regexp.MustCompile(tc.pattern)
			for _, input := range tc.hit {
				if !re.MatchString(input) {
					t.Errorf("should have hit but was allowed: %s", input)
				}
			}
			for _, input := range tc.miss {
				if re.MatchString(input) {
					t.Errorf("false interception: %s", input)
				}
			}
		})
	}
}

func TestInterceptRuleV6PatternsPreserveOldHits(t *testing.T) {
	tests := []struct {
		name            string
		oldPattern      string
		newPattern      string
		previouslyHitBy []string
	}{
		{
			"Python HTTP client DELETE",
			oldPythonHTTPClientDeletePattern,
			pythonHTTPClientDeletePattern,
			[]string{`api_client.delete(u)`, `my_session.delete(u)`, `self.http_client.delete(u)`, `requests.delete(u)`},
		},
		{
			"destructive system commands",
			`(?i)>\s*/dev/sd`,
			destructiveSystemCommandsPattern,
			[]string{`x>/dev/sdaa`, `> /dev/sdb1`, `x>/dev/sd`, `x > /dev/sd_scratch`},
		},
		{
			"kill all processes",
			oldKillAllProcessesPattern,
			killAllProcessesPattern,
			[]string{`kill -9 -1`, `killall -9 x`},
		},
		{
			"flush firewall rules",
			oldFlushFirewallRulesPattern,
			flushFirewallRulesPattern,
			[]string{`iptables -F`, `nft flush ruleset`},
		},
		{
			"curl and wget DELETE",
			oldCurlDeleteRequestPattern,
			curlDeleteRequestPattern,
			[]string{`curl -XDELETE u`, `wget --method=DELETE u`},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			oldRE := regexp.MustCompile(tc.oldPattern)
			newRE := regexp.MustCompile(tc.newPattern)
			for _, input := range tc.previouslyHitBy {
				if !oldRE.MatchString(input) {
					t.Errorf("old pattern does not match declared old hit %q", input)
				}
				if !newRE.MatchString(input) {
					t.Errorf("new pattern regressed old hit %q", input)
				}
			}
		})
	}
}

func TestInterceptRuleV6AdversarialInputs(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		input   string
		want    bool
	}{
		{"curl quoted DELETE", curlDeleteRequestPattern, `curl -X "DELETE" u`, true},
		{"curl output filename", curlDeleteRequestPattern, `curl -o deleted.txt u`, false},
		{"encoded DELETE path", curlDeleteRequestPattern, `curl https://example.com/%64elete`, false},
		{"kill wrong pid", killAllProcessesPattern, `kill -9 -12`, false},
		{"pkill prefix", killAllProcessesPattern, `pkill -KILL -1`, false},
		{"iptables escaped newline", flushFirewallRulesPattern, `iptables -S\ngrep -F x rules.txt`, false},
		{"iptables save utility", flushFirewallRulesPattern, `iptables-save -F`, false},
		{"multi-letter disk", destructiveSystemCommandsPattern, `x > /dev/sdaa`, true},
		{"mapper disk limit", destructiveSystemCommandsPattern, `x > /dev/mapper/data`, false},
		{"underscored Python client", pythonHTTPClientDeletePattern, `api_client.delete(u)`, true},
		{"Python GET", pythonHTTPClientDeletePattern, `api_client.request("GET", u)`, false},
		{"Python keyword after newline", pythonHTTPClientDeletePattern, "client.request(url,\nmethod=\"DELETE\")", false},
		{"Python keyword after JSON newline", pythonHTTPClientDeletePattern, `{"command":"client.request(url)\n method=\"DELETE\""}`, false},
		{"Python keyword on the same JSON line", pythonHTTPClientDeletePattern, `{"command":"python3 -c 'requests.request(url=u, method=\"DELETE\")'"}`, true},
		{"curl combined flags after JSON newline", curlDeleteRequestPattern, `{"command":"curl -s u\necho -sX DELETE"}`, false},
		{"curl combined flags on the same JSON line", curlDeleteRequestPattern, `{"command":"curl -sX DELETE u"}`, true},
		{"curl escaped quoted DELETE", curlDeleteRequestPattern, `{"command":"curl -X \"DELETE\" u"}`, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := regexp.MustCompile(tc.pattern).MatchString(tc.input); got != tc.want {
				t.Errorf("match=%v, want %v for %q", got, tc.want, tc.input)
			}
		})
	}
}

func TestSeedDefaultInterceptRulesV6RewritesOldPatternsAndMessage(t *testing.T) {
	d := openTargetDB(t)
	updates := []struct{ name, old, new string }{
		{"[built-in] Kill all processes", oldKillAllProcessesPattern, killAllProcessesPattern},
		{"[built-in] Flush firewall rules", oldFlushFirewallRulesPattern, flushFirewallRulesPattern},
		{"[built-in] curl / wget sending DELETE requests", oldCurlDeleteRequestPattern, curlDeleteRequestPattern},
		{"[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)", oldPythonHTTPClientDeletePattern, pythonHTTPClientDeletePattern},
		{"[built-in] Destructive system commands", oldDestructiveSystemCommandsV6Pattern, destructiveSystemCommandsPattern},
	}
	t.Cleanup(func() {
		for _, u := range updates {
			_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, u.new, u.name)
		}
		_, _ = d.Exec(`UPDATE intercept_rules SET message=$1 WHERE name=$2`, killAllProcessesMessage, updates[0].name)
		_, _ = d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v6'`)
		_ = d.seedDefaultInterceptRulesV6()
	})

	pattern := func(name string) string {
		t.Helper()
		var got string
		if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return got
	}
	message := func(name string) string {
		t.Helper()
		var got string
		if err := d.QueryRow(`SELECT message FROM intercept_rules WHERE name=$1`, name).Scan(&got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return got
	}

	for _, u := range updates {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, u.old, u.name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET message=$1 WHERE name=$2`, oldKillAllProcessesMessage, updates[0].name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v6'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV6(); err != nil {
		t.Fatal(err)
	}

	for _, u := range updates {
		if got := pattern(u.name); got != u.new {
			t.Errorf("%s: pattern=%q, want %q", u.name, got, u.new)
		}
	}
	if got := message(updates[0].name); got != killAllProcessesMessage {
		t.Errorf("kill message=%q, want %q", got, killAllProcessesMessage)
	}

	const editedPattern = `(?i)operator-edit`
	const editedMessage = "operator-edited message"
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, message=$2 WHERE name=$3`, oldKillAllProcessesPattern, editedMessage, updates[0].name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, editedPattern, updates[3].name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v6'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV6(); err != nil {
		t.Fatal(err)
	}
	if got := pattern(updates[0].name); got != killAllProcessesPattern {
		t.Errorf("kill row with an operator-edited message: pattern=%q, want the widened pattern", got)
	}
	if got := message(updates[0].name); got != editedMessage {
		t.Errorf("operator-edited kill message=%q, want %q", got, editedMessage)
	}
	if got := pattern(updates[3].name); got != editedPattern {
		t.Errorf("operator-edited Python pattern=%q, want %q", got, editedPattern)
	}
	if value, _, err := d.GetSetting("intercept_default_rules_v6"); err != nil || value != "done" {
		t.Errorf("v6 flag=(%q, %v), want (done, nil)", value, err)
	}

	// Once the flag is set, a later call is a no-op.
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, message=$2 WHERE name=$3`, oldKillAllProcessesPattern, oldKillAllProcessesMessage, updates[0].name); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV6(); err != nil {
		t.Fatal(err)
	}
	if got := pattern(updates[0].name); got != oldKillAllProcessesPattern {
		t.Errorf("idempotent seed rewrote pattern after flag was set: %q", got)
	}
	if got := message(updates[0].name); got != oldKillAllProcessesMessage {
		t.Errorf("idempotent seed rewrote message after flag was set: %q", got)
	}
}
