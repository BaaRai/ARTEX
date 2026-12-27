package intercept

import (
	"encoding/json"
	"strings"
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
		// CodeRabbit round on #2378: the script-payload and
		// unparseable-text fallbacks read option boundaries too, so a
		// method spelling inside a header value is data, while an
		// actual expanded method option still fails closed in every
		// spelling the parsed path recognises: literal-prefixed
		// (-XP"$M", --request=P$M), positional (--request=$1) and
		// command substitution. Literal read-only methods stay
		// read-only in the fallback as well.
		{`python3 -c 'import os; os.system("curl -H \"X-Note: -X $METHOD\" https://target.lab.local/")'`, false},
		{`python3 -c 'import os; os.system("curl -X $METHOD https://target.lab.local/api")'`, true},
		{`python3 -c 'import os; os.system("curl --request=$1 https://target.lab.local/api")'`, true},
		{`curl -H 'X-Note: -X $METHOD' https://target.lab.local/ '`, false},
		{`curl -XP"$M" https://target.lab.local/api '`, true},
		{`curl --request=P$M https://target.lab.local/api '`, true},
		{`curl --request=$1 https://target.lab.local/api '`, true},
		{`curl -X $1 https://target.lab.local/api '`, true},
		{"curl -X `printf POST` https://target.lab.local/api '", true},
		{`curl --request=GET https://target.lab.local/ '`, false},
		{`curl -XGET https://target.lab.local/ '`, false},
		{`curl --request GET https://target.lab.local/ '`, false},
		// A method override header value that only exists at run time
		// is unknown however the expansion is spelled: command
		// substitution, backticks, a positional parameter or a
		// literal prefix in front of the expansion. Literal
		// read-only overrides stay read-only.
		{`curl -H "X-HTTP-Method-Override: $(printf POST)" https://target.lab.local/api`, true},
		{"curl -H \"X-HTTP-Method-Override: `printf POST`\" https://target.lab.local/api", true},
		{`curl -H "X-HTTP-Method-Override: $1" https://target.lab.local/api`, true},
		{`curl -H 'X-HTTP-Method-Override: P'"$M" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: P$M" https://target.lab.local/api`, true},
		{`curl -H 'X-HTTP-Method-Override: GET' https://target.lab.local/`, false},
		{`curl -H 'X-HTTP-Method-Override: HEAD' https://target.lab.local/`, false},
		{`curl -H 'X-HTTP-Method-Override: OPTIONS' https://target.lab.local/`, false},
		{`curl -H 'X-HTTP-Method-Override: DELETE' https://target.lab.local/api`, true},
		{`python3 -c 'import os; os.system("curl -H \"X-HTTP-Method-Override: $(printf POST)\" https://target.lab.local/api")'`, true},
		{`curl -H 'X-HTTP-Method-Override: GET' -H 'X-Note: $M' https://target.lab.local/`, false},
		{`python3 -c 'import os; os.system("curl -H \"X-HTTP-Method-Override: DELETE\" https://target.lab.local/api")'`, true},
		// A raw request written with escaped line endings ends the
		// override value at the escape, so a POST override is seen
		// and a GET override stays read-only.
		{`printf 'GET / HTTP/1.1\r\nHost: target.lab.local\r\nX-HTTP-Method-Override: POST\r\n\r\n' | openssl s_client -quiet -connect target.lab.local:443`, true},
		{`printf 'GET / HTTP/1.1\r\nHost: target.lab.local\r\nX-HTTP-Method-Override: GET\r\n\r\n' | openssl s_client -quiet -connect target.lab.local:443`, false},
		{`printf 'GET / HTTP/1.1\nHost: target.lab.local\nX-HTTP-Method-Override: DELETE\n\n' | openssl s_client -quiet -connect target.lab.local:443`, true},
		// Adjacent quoted and unquoted segments are one shell word,
		// so the complete override value is classified: an
		// expansion in a later segment is unknown, a literal method
		// split across segments still counts, and a split literal
		// read-only method stays read-only.
		{`curl -H "X-HTTP-Method-Override: ""$METHOD" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: "P"$M" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: ""POST" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: "PO"ST" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: "G"ET" https://target.lab.local/`, false},
		// An unquoted glob in a method value expands to whatever
		// filenames match, so it is unknown in the text fallback
		// exactly as in the parsed path. A quoted glob is literal
		// text and a literal read-only method stays read-only.
		{`curl -X P* https://target.lab.local/api '`, true},
		{`curl -X P? https://target.lab.local/api '`, true},
		{`curl --request=P* https://target.lab.local/api '`, true},
		{`curl -X 'P*' https://target.lab.local/api '`, false},
		{`curl -H X-HTTP-Method-Override:P* https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: P*" https://target.lab.local/api`, false},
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

// Repeated override headers with an unmatched parenthesis must not
// rescan the remaining suffix for every match. The value never
// terminates within the scan bound, so it is unknown and fails
// closed instead of costing quadratic time during classification.
func TestMethodOverrideMutatingRepeatedUnmatchedParen(t *testing.T) {
	text := strings.Repeat("X-HTTP-Method-Override: ( ", 10000)
	if !methodOverrideMutating(text) {
		t.Errorf("repeated unmatched override value: mutating = false, want true (unknown value fails closed)")
	}
	if methodOverrideMutating(strings.Repeat("X-HTTP-Method-Override: GET ", 10000)) {
		t.Errorf("repeated literal GET override: mutating = true, want false")
	}
}
