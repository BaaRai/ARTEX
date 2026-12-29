package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

// The dynamic loader runs the program named after its options, under
// whichever of its names the path carries: ld.so, ld-linux-x86-64.so.2,
// ld-musl-x86_64.so.1 and the rest. The always-allow denylist already
// normalises those names, but the mutation classification never
// stepped past the loader, so a mutating request behind one was
// classified read-only: it needed no baseline, took no mutation
// lease, and its completion could be recorded as the read-only
// baseline for the host.
func TestClassifyHTTPActionDynamicLoader(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"ld.so post", `ld.so curl -X POST https://api.example.test/x`, true},
		{"ld-linux path post", `/lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x`, true},
		{"ld-musl path post", `/lib/ld-musl-x86_64.so.1 curl -d a=1 https://api.example.test/x`, true},
		{"ld.so versioned post", `/lib/ld-2.39.so curl -X DELETE https://api.example.test/x`, true},
		{"library path option post", `ld.so --library-path /tmp/libs curl -X PUT https://api.example.test/x`, true},
		{"library path attached post", `ld.so --library-path=/tmp/libs curl -X PATCH https://api.example.test/x`, true},
		{"preload option post", `ld.so --preload /tmp/hook.so curl -X POST https://api.example.test/x`, true},
		{"argv0 option post", `ld.so --argv0 curl curl -X POST https://api.example.test/x`, true},
		{"inhibit cache post", `ld.so --inhibit-cache curl -X POST https://api.example.test/x`, true},
		{"audit option post", `ld.so --audit /tmp/audit.so curl -d a=1 https://api.example.test/x`, true},
		{"loader shell payload post", `ld.so sh -c 'curl -X POST https://api.example.test/x'`, true},
		{"loader behind a wrapper", `sudo /lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x`, true},
		{"loader inside a shell payload", `sh -c '/lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x'`, true},
		{"loader as a find child", `find . -exec /lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x \;`, true},
		{"loader as a parallel child", `parallel /lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x ::: a`, true},
		{"loader in a python argv list post", `python3 -c 'import subprocess; subprocess.run(["ld-linux-x86-64.so.2", "curl", "-X", "POST", "https://api.example.test/x"])'`, true},
		{"loader path in a python argv list post", `python3 -c 'import subprocess; subprocess.run(["/lib64/ld-linux-x86-64.so.2", "curl", "-X", "POST", "https://api.example.test/x"])'`, true},
		{"loader in a python argv list read-only", `python3 -c 'import subprocess; subprocess.run(["ld-linux-x86-64.so.2", "curl", "https://api.example.test/x"])'`, false},
		{"ld.so read-only command", `ld.so curl https://api.example.test/x`, false},
		{"ld-linux read-only command", `/lib64/ld-linux-x86-64.so.2 curl https://api.example.test/x`, false},
		{"ld.so list runs no program", `ld.so --list curl -X POST https://api.example.test/x`, false},
		{"ld.so verify runs no program", `ld.so --verify curl -X POST https://api.example.test/x`, false},
		{"ld.so help", `ld.so --help`, false},
		{"loader printed payload", `ld.so echo curl -X POST https://api.example.test/x`, false},
		{"loader mentioned as text", `echo 'ld.so curl -X POST https://api.example.test/x'`, false},
		{"loader without a program", `ld.so --library-path /tmp/libs`, false},
		{"argv0 value is not a client flag", `/lib64/ld-linux-x86-64.so.2 --argv0 --data=foo curl https://api.example.test/x`, false},
		{"argv0 value in a python argv list is not a client flag", `python3 -c 'import subprocess; subprocess.run(["ld-linux-x86-64.so.2", "--argv0", "--data=foo", "curl", "https://api.example.test/x"])'`, false},
		{"wrapper option value is not a client flag", `env NOTE=--data=foo curl https://api.example.test/x`, false},
		{"argv0 with a genuine child body", `ld.so --argv0 worker curl -d body https://api.example.test/x`, true},
		{"argv0 in a python argv list with a genuine child body", `python3 -c 'import subprocess; subprocess.run(["ld-linux-x86-64.so.2", "--argv0", "worker", "curl", "-d", "body", "https://api.example.test/x"])'`, true},
		{"concatenated script flag text still mutates", `python3 -c 'import subprocess; subprocess.run("curl " + "-X POST https://api.example.test/x", shell=True)'`, true},
		{"raw request line in the statement still mutates", `ld.so --argv0 'POST /x HTTP/1.1' curl https://api.example.test/x`, true},
		// A method value that only exists at run time stays unknown
		// when a wrapper sits between the exec wrapper and the
		// client: rendering the unwrapped child must not quote the
		// expansion into a literal method.
		{"wrapped find child expanded method", `find /dev/null -exec sudo curl -X "$METHOD" https://api.example.test/x \;`, true},
		{"loader find child expanded method", `find /dev/null -exec /lib64/ld-linux-x86-64.so.2 curl -X "$METHOD" https://api.example.test/x \;`, true},
		{"wrapped parallel child expanded method", `parallel sudo curl -X "$METHOD" https://api.example.test/x ::: a`, true},
		{"loader parallel child expanded method", `parallel ld.so curl -X "$METHOD" https://api.example.test/x ::: a`, true},
		{"wrapper outside find expanded method", `sudo find /dev/null -exec curl -X "$METHOD" https://api.example.test/x \;`, true},
		{"wrapper outside parallel expanded method", `sudo parallel curl -X "$METHOD" https://api.example.test/x ::: a`, true},
		{"wrapped find child attached expanded method", `find /dev/null -exec sudo curl -X"$METHOD" https://api.example.test/x \;`, true},
		{"wrapped parallel child attached expanded method", `parallel sudo curl --request="$METHOD" https://api.example.test/x ::: a`, true},
		{"wrapped find child glob method", `find /dev/null -exec sudo curl -X P* https://api.example.test/x \;`, true},
		{"wrapped parallel child glob method", `parallel sudo curl -X P* https://api.example.test/x ::: a`, true},
		{"wrapped find child literal method text", `find /dev/null -exec sudo curl -X '$METHOD' https://api.example.test/x \;`, false},
		{"wrapped find child quoted glob method", `find /dev/null -exec sudo curl -X 'P*' https://api.example.test/x \;`, false},
		{"wrapped parallel child read-only", `parallel sudo curl https://api.example.test/x ::: a`, false},
		{"argv0 value in a find child is not a client flag", `find /dev/null -exec ld.so --argv0 --data=foo curl https://api.example.test/x \;`, false},
		// Brace expansion builds the body flag as its own word:
		// {{a},-d=1} expands to {a} and -d=1, {-d,x=1} to -d and
		// x=1. The check must see each expanded word, in a find or
		// parallel child and on the direct path alike. A brace
		// group bash does not expand ({a},-d=1, {}) stays literal.
		{"find child nested brace body", `find . -exec curl {{a},-d=1} https://api.example.test/x \;`, true},
		{"parallel child nested brace body", `parallel curl {{a},-d=1} https://api.example.test/x ::: a`, true},
		{"find child flat brace body", `find . -exec curl {-d,x=1} https://api.example.test/x \;`, true},
		{"parallel child flat brace body", `parallel curl {-d,x=1} https://api.example.test/x ::: a`, true},
		{"direct flat brace body", `curl {-d,x=1} https://api.example.test/x`, true},
		{"direct nested brace body", `curl {{a},-d=1} https://api.example.test/x`, true},
		{"find child unexpanded brace group", `find . -exec curl {a},-d=1 https://api.example.test/x \;`, false},
		{"direct unexpanded brace group", `curl {a},-d=1 https://api.example.test/x`, false},
		{"find child literal empty braces", `find . -exec curl {} https://api.example.test/x \;`, false},
		{"direct literal empty braces", `curl {} https://api.example.test/x`, false},
		// GNU parallel without -q runs its child through a shell
		// that expands the words again, so a quoted glob method
		// is unknown there. With -q the word stays literal.
		{"parallel child quoted glob method second expansion", `parallel sudo curl -X 'P*' https://api.example.test/x ::: a`, true},
		{"parallel quoted child quoted glob method", `parallel -q sudo curl -X 'P*' https://api.example.test/x ::: a`, false},
		{"parallel long quote child quoted glob method", `parallel --quote sudo curl -X 'P*' https://api.example.test/x ::: a`, false},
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
