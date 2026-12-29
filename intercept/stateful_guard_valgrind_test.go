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
