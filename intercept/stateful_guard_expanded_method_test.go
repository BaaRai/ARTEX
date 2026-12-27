package intercept

import (
	"encoding/json"
	"testing"
)

// An explicit method option whose value only exists at run time
// (curl -X $METHOD, --request=$METHOD) sends whatever the shell expands
// it to, so the guard cannot read it as read-only: no baseline gate and
// no mutation lease would apply to a POST the variable happened to hold.
// wget --method and curl --expand-request already fail closed on an
// unknown value; the plain curl spellings did not.
func TestClassifyHTTPActionExpandedMethodOption(t *testing.T) {
	cases := []struct {
		command  string
		mutating bool
	}{
		{`curl -X $METHOD https://target.lab.local/api`, true},
		{`curl -X$METHOD https://target.lab.local/api`, true},
		{`curl -sX $METHOD https://target.lab.local/api`, true},
		{`curl -X P"$M" https://target.lab.local/api`, true},
		{`curl --request $METHOD https://target.lab.local/api`, true},
		{`curl --request=$METHOD https://target.lab.local/api`, true},
		{`curl --request P"$M" https://target.lab.local/api`, true},
		{`curl --req $METHOD https://target.lab.local/api`, true},
		{`curlie -X $METHOD https://target.lab.local/api`, true},
		{`curl -X"$METHOD" https://target.lab.local/api`, true},
		{`find /tmp -exec curl -X $METHOD https://target.lab.local/api \;`, true},
		// Unparseable shell falls back to the command text and fails closed.
		{`curl -X $METHOD https://target.lab.local/api '`, true},
		{`curl --request=$METHOD https://target.lab.local/api '`, true},
		{`wget -qO- --method $METHOD https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: $METHOD" https://target.lab.local/api`, true},
		// Literal read-only methods stay read-only in every spelling.
		{`curl -X GET https://target.lab.local/`, false},
		{`curl -XGET https://target.lab.local/`, false},
		{`curl -sX HEAD https://target.lab.local/`, false},
		{`curl --request GET https://target.lab.local/`, false},
		{`curl --request=GET https://target.lab.local/`, false},
		{`curl --req GET https://target.lab.local/`, false},
		// A method spelling consumed as another option's value, placed
		// after --, or carried as header text sends no method.
		{`curl -o -X https://target.lab.local/`, false},
		{`curl --output -X https://target.lab.local/`, false},
		{`curl -- -X $METHOD https://target.lab.local/`, false},
		{`curl -H 'X-Note: -X $METHOD' https://target.lab.local/`, false},
		{`grep -X $METHOD https://target.lab.local/ /tmp/notes`, false},
	}
	for _, c := range cases {
		input, _ := json.Marshal(map[string]string{"command": c.command})
		hosts, mutating := ClassifyHTTPAction("Bash", input, "", "")
		if len(hosts) != 1 || hosts[0] != "target.lab.local" {
			t.Errorf("%s: hosts = %v, want [target.lab.local]", c.command, hosts)
		}
		if mutating != c.mutating {
			t.Errorf("%s: mutating = %v, want %v", c.command, mutating, c.mutating)
		}
	}
}
