package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

// valgrind, fakeroot and run0 run the rest of their argv as a command,
// and capsh runs the shell command line after its -- separator. None of
// them was unwrapped, so a mutating request behind one was classified
// read-only: it needed no baseline, took no mutation lease, and its
// completion could be recorded as the read-only baseline for the host.
func TestClassifyHTTPActionValgrindFakerootRun0Capsh(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"valgrind post", `valgrind curl -X POST https://api.example.test/x`, true},
		{"valgrind tool options post", `valgrind --tool=memcheck --leak-check=full -q curl -d a=1 https://api.example.test/x`, true},
		{"valgrind log file delete", `valgrind --log-file=/tmp/v.log --trace-children=yes curl -X DELETE https://api.example.test/x`, true},
		{"valgrind repeated verbose put", `valgrind -v -v curl -X PUT https://api.example.test/x`, true},
		{"valgrind suppressions value skipped", `valgrind --suppressions=/tmp/note.supp curl -X PATCH https://api.example.test/x`, true},
		{"valgrind shell payload post", `valgrind sh -c 'curl -X POST https://api.example.test/x'`, true},
		{"valgrind behind a wrapper", `sudo valgrind curl -X POST https://api.example.test/x`, true},
		{"valgrind inside a shell payload", `sh -c 'valgrind curl -X POST https://api.example.test/x'`, true},
		{"valgrind as a find child", `find . -exec valgrind curl -X POST https://api.example.test/x \;`, true},
		{"valgrind as a parallel child", `parallel valgrind curl -X POST https://api.example.test/x ::: a`, true},
		{"fakeroot post", `fakeroot curl -X POST https://api.example.test/x`, true},
		{"fakeroot unknown is real separator post", `fakeroot -u -- curl -X POST https://api.example.test/x`, true},
		{"fakeroot save file post", `fakeroot -s /tmp/state -- curl -d a=1 https://api.example.test/x`, true},
		{"fakeroot lib option post", `fakeroot --lib /tmp/libfakeroot.so curl -X DELETE https://api.example.test/x`, true},
		{"fakeroot faked option post", `fakeroot --faked /usr/bin/faked curl -X PUT https://api.example.test/x`, true},
		{"fakeroot fd base post", `fakeroot -b 10 curl -X PATCH https://api.example.test/x`, true},
		{"fakeroot behind a wrapper", `timeout 5 fakeroot curl -X POST https://api.example.test/x`, true},
		{"run0 post", `run0 curl -X POST https://api.example.test/x`, true},
		{"run0 user option post", `run0 -u www-data curl -X POST https://api.example.test/x`, true},
		{"run0 setenv post", `run0 --user=www-data --setenv=MODE=x curl -d a=1 https://api.example.test/x`, true},
		{"run0 unit property post", `run0 --unit=job --property=CPUQuota=50% curl -X DELETE https://api.example.test/x`, true},
		{"run0 empower post", `run0 --empower curl -X PUT https://api.example.test/x`, true},
		{"run0 chdir post", `run0 -D /tmp curl -X PATCH https://api.example.test/x`, true},
		{"run0 via shell argv post", `run0 --via-shell curl -X POST https://api.example.test/x`, true},
		{"run0 via shell text post", `run0 --via-shell 'curl -X POST https://api.example.test/x'`, true},
		{"run0 login shell text post", `run0 -i 'curl -X POST https://api.example.test/x'`, true},
		{"run0 behind a wrapper", `timeout 5 run0 curl -X POST https://api.example.test/x`, true},
		{"capsh shell text post", `capsh -- -c 'curl -X POST https://api.example.test/x'`, true},
		{"capsh drop shell text post", `capsh --drop=cap_sys_admin -- -c 'curl -d a=1 https://api.example.test/x'`, true},
		{"capsh shell option text post", `capsh --shell=/bin/sh -- -c 'curl -X DELETE https://api.example.test/x'`, true},
		{"capsh uid gid login bundle post", `capsh --uid=1000 --gid=1000 -- -lc 'curl -X PUT https://api.example.test/x'`, true},
		{"capsh behind a wrapper", `sudo capsh -- -c 'curl -X POST https://api.example.test/x'`, true},
		{"capsh inside a shell payload", `sh -c "capsh -- -c 'curl -X POST https://api.example.test/x'"`, true},
		{"capsh as a find child", `find . -exec capsh -- -c 'curl -X POST https://api.example.test/x' \;`, true},
		{"capsh command bundle trailing flag post", `capsh -- -cx 'curl -X POST https://api.example.test/x'`, true},
		{"capsh command bundle login after post", `capsh -- -cl 'curl -X POST https://api.example.test/x'`, true},
		{"capsh shell option value post", `capsh -- -o pipefail -c 'curl -X POST https://api.example.test/x'`, true},
		{"capsh shell shopt value post", `capsh -- -O extglob -c 'curl -X POST https://api.example.test/x'`, true},
		{"capsh bundled shell option value post", `capsh -- -xo pipefail -c 'curl -X POST https://api.example.test/x'`, true},
		{"capsh command bundle option value post", `capsh -- -co pipefail 'curl -X POST https://api.example.test/x'`, true},
		{"capsh plus flag post", `capsh -- +x -c 'curl -X POST https://api.example.test/x'`, true},
		{"capsh plus shell option value post", `capsh -- +o pipefail -c 'curl -X POST https://api.example.test/x'`, true},
		{"run0 description then via shell post", `run0 --description job --via-shell 'curl -X POST https://api.example.test/x'`, true},
		{"capsh option after command flag post", `capsh -- -c +x 'curl -X POST https://api.example.test/x'`, true},
		{"capsh shell option after command flag post", `capsh -- -c -o pipefail 'curl -X POST https://api.example.test/x'`, true},
		{"capsh separator after command flag post", `capsh -- -c -- 'curl -X POST https://api.example.test/x'`, true},
		{"capsh trace after command flag post", `capsh -- -c -x 'curl -X POST https://api.example.test/x'`, true},
		{"capsh bare dash after command flag post", `capsh -- -c - 'curl -X POST https://api.example.test/x'`, true},
		{"capsh option after command flag behind a wrapper", `sudo capsh -- -c +x 'curl -X POST https://api.example.test/x'`, true},
		{"valgrind read-only command", `valgrind curl https://api.example.test/x`, false},
		{"valgrind tool read-only command", `valgrind --tool=memcheck curl https://api.example.test/x`, false},
		{"valgrind help", `valgrind --help`, false},
		{"valgrind printed payload", `valgrind echo curl -X POST https://api.example.test/x`, false},
		{"valgrind mentioned as text", `echo 'valgrind curl -X POST https://api.example.test/x'`, false},
		{"fakeroot read-only command", `fakeroot curl https://api.example.test/x`, false},
		{"fakeroot help", `fakeroot --help`, false},
		{"fakeroot printed payload", `fakeroot echo curl -X POST https://api.example.test/x`, false},
		{"run0 read-only command", `run0 curl https://api.example.test/x`, false},
		{"run0 help", `run0 --help`, false},
		{"run0 reset timestamp", `run0 -k`, false},
		{"run0 validate", `run0 --validate`, false},
		{"run0 via shell printed text", `run0 --via-shell 'echo curl -X POST https://api.example.test/x'`, false},
		{"run0 via shell printed argv", `run0 --via-shell echo curl -X POST https://api.example.test/x`, false},
		{"run0 printed payload", `run0 echo curl -X POST https://api.example.test/x`, false},
		{"capsh print", `capsh --print`, false},
		{"capsh read-only shell text", `capsh -- -c 'curl https://api.example.test/x'`, false},
		{"capsh printed shell text", `capsh -- -c 'echo curl -X POST https://api.example.test/x'`, false},
		{"capsh mentioned as text", `echo 'capsh -- -c curl -X POST https://api.example.test/x'`, false},
		{"capsh decode", `capsh --decode=000001ffffffffff`, false},
		{"capsh without separator runs no command", `capsh --drop=cap_sys_admin curl -X POST https://api.example.test/x`, false},
		{"capsh script file is not a command line", `capsh -- curl -X POST https://api.example.test/x`, false},
		{"fakeroot long unknown is real post", `fakeroot --unknown-is-real curl -X POST https://api.example.test/x`, true},
		{"run0 description value is not via shell", `run0 --description --via-shell echo 'a; curl -X POST https://api.example.test/x'`, false},
		{"run0 user value is not via shell", `run0 -u --via-shell echo 'a; curl -X POST https://api.example.test/x'`, false},
		{"capsh shell option consumes command flag", `capsh -- -o -c 'curl -X POST https://api.example.test/x'`, false},
		{"capsh option after command flag printed payload", `capsh -- -c +x 'echo curl -X POST https://api.example.test/x'`, false},
		{"capsh separator without command flag is a script", `capsh -- -- 'curl -X POST https://api.example.test/x'`, false},
		{"capsh long option after command flag runs nothing", `capsh -- -c --login 'echo curl -X POST https://api.example.test/x'`, false},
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

// A shell payload built at run time cannot be read, so the
// classification is incomplete and fails closed as possibly mutating
// instead of falling through to read-only. No host is known for the
// bare runtime words, so those cases assert the mutating verdict
// only. The run0 and watch readings join their words into a shell
// command line the same way, so a runtime word there must keep the
// same incomplete signal instead of looking like a fully inspected
// command. A find or parallel child arrives as rendered text whose
// decoded words stay literal with the expansion recorded on them, so
// the same payload behind a child must fail closed too, with the
// host it names still collected.
func TestClassifyHTTPActionCapshRuntimePayload(t *testing.T) {
	for _, tc := range []struct {
		command  string
		wantHost bool
	}{
		{`capsh -- -c "$CMD"`, false},
		{`capsh -- -lc "$CMD"`, false},
		{`capsh -- -c "curl -X POST https://api.example.test/$P"`, true},
		{`run0 --via-shell "$CMD"`, false},
		{`run0 -i "$CMD"`, false},
		{`run0 --via-shell "curl -X POST https://api.example.test/$P"`, true},
		{`run0 -i "curl -X POST https://api.example.test/$P"`, true},
		{`watch "$CMD"`, false},
		{`watch "curl -X POST https://api.example.test/$P"`, true},
		{`watch "curl $FLAGS https://api.example.test/x"`, true},
		{`find . -exec watch "curl $FLAGS https://api.example.test/x" \;`, true},
		{`parallel watch "curl $FLAGS https://api.example.test/x" ::: a`, true},
		{`find . -exec run0 --via-shell "curl $FLAGS https://api.example.test/x" \;`, true},
		{`parallel run0 --via-shell "curl $FLAGS https://api.example.test/x" ::: a`, true},
		{`find . -exec capsh -- -c "curl $FLAGS https://api.example.test/x" \;`, true},
		{`parallel capsh -- -c "curl $FLAGS https://api.example.test/x" ::: a`, true},
		{`find . -exec capsh -- -c -- "curl $FLAGS https://api.example.test/x" \;`, true},
		{`parallel capsh -- -c -- "curl $FLAGS https://api.example.test/x" ::: a`, true},
		// An option word built at run time can carry the -c itself:
		// with OPTS=-c the next word is the payload, so an expanding
		// option word must fail closed instead of reading as a
		// script name or a bundle without c.
		{`find . -exec capsh -- "$OPTS" 'curl -X POST https://api.example.test/x' \;`, true},
		{`find . -exec capsh -- -"$OPTS" 'curl -X POST https://api.example.test/x' \;`, true},
		// The legacy $[expr] arithmetic form expands like
		// $((expr)): bash re-evaluates the value of N, so a value
		// such as a[$(...)] runs its command substitution.
		{`find . -exec capsh -- -c "echo $[N] https://api.example.test/x" \;`, true},
	} {
		hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
		if !mutating {
			t.Errorf("mutating = false, want true for %q", tc.command)
		}
		if tc.wantHost && !slices.Contains(hosts, "api.example.test") {
			t.Errorf("hosts = %v, want api.example.test for %q", hosts, tc.command)
		}
	}
	// Fixed child payloads keep their verdict: a read-only request
	// and printed request text behind a child stay reads.
	for _, command := range []string{
		`find . -exec watch 'curl https://api.example.test/x' \;`,
		`parallel watch 'curl https://api.example.test/x' ::: a`,
		`find . -exec run0 --via-shell 'echo curl -X POST https://api.example.test/x' \;`,
		`parallel capsh -- -c 'curl https://api.example.test/x' ::: a`,
		`find . -exec capsh -- -c -- 'echo curl -X POST https://api.example.test/x' \;`,
		`find . -exec capsh -- -c 'echo curl -X POST https://api.example.test/x' \;`,
		// A dollar sign that starts no expansion is literal text:
		// trailing, before a slash or a dot, and before a space.
		`find . -exec capsh -- -c "curl https://api.example.test/$" \;`,
		`find . -exec capsh -- -c "curl https://api.example.test/$/x" \;`,
		`find . -exec capsh -- -c "curl https://api.example.test/$.json" \;`,
		`parallel capsh -- -c "curl https://api.example.test/$" ::: a`,
		// A single-quoted $[N] in the payload is literal text the
		// inner shell prints, not an expansion.
		`find . -exec capsh -- -c 'echo '\''$[N]'\'' https://api.example.test/x' \;`,
	} {
		if _, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), command, ""); mutating {
			t.Errorf("mutating = true, want false for %q", command)
		}
	}
}

// A decoded child word records whether it holds a live expansion.
// The legacy $[expr] arithmetic form is one, like $((expr)); a
// single-quoted $[expr] and a $ that starts no expansion stay
// literal.
func TestShellWordAtLegacyArithmeticExpansion(t *testing.T) {
	for _, tc := range []struct {
		word    string
		expands bool
	}{
		{`"$[N]"`, true},
		{`"$((N))"`, true},
		{`'$[N]'`, false},
		{`"https://api.example.test/$"`, false},
		{`"https://api.example.test/$/x"`, false},
		{`"https://api.example.test/$.json"`, false},
	} {
		_, expands, _, _, _ := shellWordAt([]callWord{{Value: tc.word, Literal: true, rendered: true}}, 0)
		if expands != tc.expands {
			t.Errorf("expands = %v, want %v for %q", expands, tc.expands, tc.word)
		}
	}
}
