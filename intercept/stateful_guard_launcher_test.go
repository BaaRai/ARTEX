package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

// tmux runs the command text its subcommands carry, and bwrap runs the argv
// after its own options. The argv deny and ask rules already unwrap both,
// but the mutation classification did not: a POST behind either was
// classified read-only, so it needed no baseline and took no mutation
// lease, and its completion could be recorded as the read-only baseline
// for the host.
func TestClassifyHTTPActionTmuxBwrapCommand(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"tmux new-session quoted post", `tmux new-session -d 'curl -X POST https://api.example.test/x'`, true},
		{"tmux new-session argv post", `tmux new-session -d curl -X POST https://api.example.test/x`, true},
		{"tmux new-window quoted post", `tmux new-window 'curl -d a=1 https://api.example.test/x'`, true},
		{"tmux split-window quoted post", `tmux split-window -h 'curl -X DELETE https://api.example.test/x'`, true},
		{"tmux respawn-pane quoted post", `tmux respawn-pane -k 'curl -X PUT https://api.example.test/x'`, true},
		{"tmux respawn-window argv post", `tmux respawn-window -k curl -X PATCH https://api.example.test/x`, true},
		{"tmux display-popup quoted post", `tmux display-popup -E 'curl -X POST https://api.example.test/x'`, true},
		{"tmux run-shell post", `tmux run-shell 'curl -X POST https://api.example.test/x'`, true},
		{"tmux run-shell background post", `tmux run-shell -b 'curl -X POST https://api.example.test/x'`, true},
		{"tmux global shell command post", `tmux -c 'curl -X POST https://api.example.test/x'`, true},
		{"tmux socket option value skipped", `tmux -L work new-session -d 'curl -X POST https://api.example.test/x'`, true},
		{"tmux session name option value skipped", `tmux new-session -d -s curl 'curl -X POST https://api.example.test/x'`, true},
		{"tmux environment option value skipped", `tmux new-session -d -e MODE=curl 'curl -X POST https://api.example.test/x'`, true},
		{"tmux chained subcommand post", `tmux new-session -d 'echo hi' \; run-shell 'curl -X POST https://api.example.test/x'`, true},
		{"tmux run-shell command string post", `tmux run-shell -C "run-shell 'curl -X POST https://api.example.test/x'"`, true},
		{"tmux if-shell condition post", `tmux if-shell 'curl -X POST https://api.example.test/x' 'display-message ok'`, true},
		{"tmux pipe-pane post", `tmux pipe-pane 'curl -X POST https://api.example.test/x'`, true},
		{"tmux send-keys post with enter", `tmux send-keys 'curl -X POST https://api.example.test/x' Enter`, true},
		{"tmux behind a wrapper", `sudo tmux run-shell 'curl -X POST https://api.example.test/x'`, true},
		{"tmux inside a shell payload", `sh -c "tmux run-shell 'curl -X POST https://api.example.test/x'"`, true},
		{"tmux as a find child", `find . -exec tmux run-shell 'curl -X POST https://api.example.test/x' \;`, true},
		{"tmux as a parallel child", `parallel tmux run-shell 'curl -X POST https://api.example.test/x' ::: a`, true},
		{"bwrap post after bind options", `bwrap --ro-bind / / --dev /dev curl -X POST https://api.example.test/x`, true},
		{"bwrap post after separator", `bwrap --ro-bind / / -- curl -X POST https://api.example.test/x`, true},
		{"bwrap shell payload post", `bwrap --ro-bind / / sh -c 'curl -X POST https://api.example.test/x'`, true},
		{"bwrap setenv value skipped", `bwrap --setenv MODE curl curl -X POST https://api.example.test/x`, true},
		{"bwrap bind destination skipped", `bwrap --bind /tmp curl curl -X POST https://api.example.test/x`, true},
		{"bwrap behind a wrapper", `timeout 5 bwrap --ro-bind / / curl -d a=1 https://api.example.test/x`, true},
		{"bwrap inside a shell payload", `sh -c 'bwrap --ro-bind / / curl -X POST https://api.example.test/x'`, true},
		{"bwrap as a find child", `find . -exec bwrap --ro-bind / / curl -X POST https://api.example.test/x \;`, true},
		{"bwrap as a parallel child", `parallel bwrap --ro-bind / / curl -X POST https://api.example.test/x ::: a`, true},
		{"tmux new-session read-only command", `tmux new-session -d 'curl https://api.example.test/x'`, false},
		{"tmux run-shell read-only command", `tmux run-shell 'curl https://api.example.test/x'`, false},
		{"tmux list-sessions", `tmux list-sessions`, false},
		{"tmux new-session without a command", `tmux new-session -d`, false},
		{"tmux send-keys without enter", `tmux send-keys 'curl -X POST https://api.example.test/x'`, false},
		{"tmux printed payload", `tmux run-shell 'echo curl -X POST https://api.example.test/x'`, false},
		{"tmux mentioned as text", `echo 'tmux run-shell curl -X POST https://api.example.test/x'`, false},
		{"tmux opaque payload", `tmux run-shell "$CMD"`, false},
		{"bwrap read-only command", `bwrap --ro-bind / / --dev /dev curl https://api.example.test/x`, false},
		{"bwrap without a command", `bwrap --ro-bind / / --dev /dev`, false},
		{"bwrap printed payload", `bwrap --ro-bind / / echo curl -X POST https://api.example.test/x`, false},
		{"bwrap mentioned as text", `echo 'bwrap curl -X POST https://api.example.test/x'`, false},
		{"bwrap opaque bind source, fixed command", `bwrap --bind "$SRC" / curl -X POST https://api.example.test/x`, true},
		{"bwrap opaque command", `bwrap --ro-bind / / "$CMD"`, false},
		{"tmux at the nesting depth boundary", `sh -c 'sh -c "sh -c \"tmux run-shell '\''curl -X POST https://api.example.test/x'\''\""'`, true},
		{"bwrap running tmux post", `bwrap --ro-bind / / tmux run-shell 'curl -X POST https://api.example.test/x'`, true},
		{"tmux running bwrap post", `tmux run-shell 'bwrap --ro-bind / / curl -X POST https://api.example.test/x'`, true},
		{"printed tmux payload as a find child", `find . -exec tmux run-shell 'echo curl -X POST https://api.example.test/x' \;`, false},
		{"printed bwrap payload as a find child", `find . -exec bwrap --ro-bind / / echo curl -X POST https://api.example.test/x \;`, false},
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
