package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

// su, runuser, script and sg run a shell command line given as text, and
// watch without -x joins its arguments and runs them through sh -c. The argv
// deny and ask rules already unwrap all of these, but the mutation
// classification did not: a POST behind any of them was classified
// read-only, so it needed no baseline and took no mutation lease, and its
// completion could be recorded as the read-only baseline for the host.
func TestClassifyHTTPActionRunnerCommandText(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"su command after user", `su nobody -c 'curl -X POST https://api.example.test/x'`, true},
		{"su command before user", `su -c 'curl -X POST https://api.example.test/x' nobody`, true},
		{"su long command", `su --command='curl -X POST https://api.example.test/x' nobody`, true},
		{"su shell option value skipped", `su -s /bin/bash -c 'curl -d a=1 https://api.example.test/x' nobody`, true},
		{"su attached command", `su nobody -c'curl -X DELETE https://api.example.test/x'`, true},
		{"runuser command text", `runuser -u nobody -c 'curl -X POST https://api.example.test/x'`, true},
		{"runuser direct command", `runuser -u nobody -- curl -X POST https://api.example.test/x`, true},
		{"runuser direct command no separator", `runuser --user=nobody curl -X POST https://api.example.test/x`, true},
		{"script command", `script -qec 'curl -X POST https://api.example.test/x' /dev/null`, true},
		{"script long command", `script --command='curl -X POST https://api.example.test/x' /dev/null`, true},
		{"script timing option value skipped", `script -o /tmp/timing -c 'curl -X POST https://api.example.test/x' /dev/null`, true},
		{"sg command flag", `sg docker -c 'curl -X POST https://api.example.test/x'`, true},
		{"sg bare command", `sg docker 'curl -X POST https://api.example.test/x'`, true},
		{"watch quoted command", `watch 'curl -X POST https://api.example.test/x'`, true},
		{"watch interval quoted command", `watch -n 5 'curl -X POST https://api.example.test/x'`, true},
		{"watch compound command", `watch 'curl -X POST https://api.example.test/x; echo done'`, true},
		{"watch plain argv command", `watch curl -X POST https://api.example.test/x`, true},
		{"watch exec command", `watch -x curl -X POST https://api.example.test/x`, true},
		{"watch differences option", `watch -d curl -X POST https://api.example.test/x`, true},
		{"runner as a find child", `find . -exec su nobody -c 'curl -X POST https://api.example.test/x' \;`, true},
		{"watch as a find child", `find . -exec watch 'curl -X POST https://api.example.test/x' \;`, true},
		{"runner behind a wrapper", `timeout 5 su nobody -c 'curl -X POST https://api.example.test/x'`, true},
		{"runner inside a shell payload", `sh -c "su nobody -c 'curl -X POST https://api.example.test/x'"`, true},
		{"su read-only command", `su nobody -c 'curl https://api.example.test/x'`, false},
		{"script read-only command", `script -c 'curl https://api.example.test/x' /dev/null`, false},
		{"runuser read-only direct command", `runuser -u nobody -- curl https://api.example.test/x`, false},
		{"sg read-only command", `sg docker -c 'curl https://api.example.test/x'`, false},
		{"watch read-only quoted command", `watch 'curl https://api.example.test/x'`, false},
		{"watch read-only exec command", `watch -x curl https://api.example.test/x`, false},
		{"su without a command", `su nobody`, false},
		{"runuser without a command", `runuser -u nobody`, false},
		{"sg without a command", `sg docker`, false},
		{"watch without a command", `watch -n 5`, false},
		{"script typescript only", `script /tmp/typescript`, false},
		{"watch local command", `watch -n 5 echo hello`, false},
		{"runner mentioned as text", `echo 'su nobody -c curl -X POST https://api.example.test/x'`, false},
		{"option value that looks like a command flag", `su -s -c nobody`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
			if mutating != tc.want {
				t.Fatalf("mutating = %v, want %v for %q", mutating, tc.want, tc.command)
			}
			if tc.want && !slices.Contains(hosts, "api.example.test") {
				t.Fatalf("hosts = %v, want api.example.test for %q", hosts, tc.command)
			}
		})
	}
}
