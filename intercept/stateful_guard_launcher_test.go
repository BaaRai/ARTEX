package intercept

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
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
		{"mixed quote shell payload as a find child", `find . -exec sh -c cu'rl -X POST https://api.example.test/x' \;`, true},
		{"mixed quote shell payload as a parallel child", `parallel sh -c cu'rl -X POST https://api.example.test/x' ::: a`, true},
		{"printed mixed quote shell payload as a find child", `find . -exec sh -c ec'ho curl -X POST https://api.example.test/x' \;`, false},
		{"tmux send-keys as a find child", `find . -exec tmux send-keys 'curl -X POST https://api.example.test/x' Enter \;`, true},
		{"tmux send-keys as a parallel child", `parallel tmux send-keys 'curl -X POST https://api.example.test/x' Enter ::: a`, true},
		{"tmux if-shell as a find child", `find . -exec tmux if-shell 'curl -X POST https://api.example.test/x' 'display-message ok' \;`, true},
		{"tmux set-hook as a find child", `find . -exec tmux set-hook after-new-session "run-shell 'curl -X POST https://api.example.test/x'" \;`, true},
		{"tmux set-option as a find child", `find . -exec tmux set-option default-command 'curl -X POST https://api.example.test/x' \;`, true},
		{"tmux if-shell format condition is not a command", `tmux if-shell -F "run-shell 'curl -X POST https://api.example.test/x'" 'display-message ok'`, false},
		{"tmux if-shell format branch post", `tmux if-shell -F '#{==:#{session_name},work}' "run-shell 'curl -X POST https://api.example.test/x'"`, true},
		{"tmux send-keys literal enter word", `tmux send-keys -l 'curl -X POST https://api.example.test/x' Enter`, false},
		{"tmux send-keys literal embedded newline", `tmux send-keys -l $'curl -X POST https://api.example.test/x\n'`, true},
		{"tmux send-keys embedded newline submits", `tmux send-keys $'curl -X POST https://api.example.test/x\n'`, true},
		{"tmux send-keys unsubmitted tail", `tmux send-keys 'echo ok' Enter 'curl -X POST https://api.example.test/x'`, false},
		{"tmux send-keys submitted head", `tmux send-keys 'curl -X POST https://api.example.test/x' Enter 'echo ok'`, true},
		{"tmux run-shell positional url", `tmux run-shell 'curl -X POST #{1}' https://api.example.test/x`, true},
		{"tmux run-shell positional method", `tmux run-shell 'curl -X #{1} https://api.example.test/x' POST`, true},
		{"tmux run-shell printed positional", `tmux run-shell 'echo curl -X POST #{1}' https://api.example.test/x`, false},
		{"bwrap setenv note is not a curl flag", `bwrap --ro-bind / / --setenv NOTE 'note -X POST' curl https://api.example.test/x`, false},
		{"tmux session name is not a curl flag", `tmux new-session -d -s 'curl -X POST https://api.example.test/x' 'curl https://api.example.test/x'`, false},
		{"tmux send-keys interrupt clears the line", `tmux send-keys 'curl -X POST https://api.example.test/x' C-c 'echo ok' Enter`, false},
		{"tmux run-shell positional as a find child", `find . -exec tmux run-shell 'curl -X POST #{1}' https://api.example.test/x \;`, true},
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

// Launcher environment values feed the child through a variable, so host
// filtering must see them under their name: a value read by the mutating
// request keeps its host, a value read only by an offline preview drops.
func TestClassifyHTTPActionLauncherEnvironmentHosts(t *testing.T) {
	cases := []struct {
		name    string
		command string
	}{
		{"bwrap setenv feeds post", `bwrap --ro-bind / / --setenv URL https://api.example.test/x sh -c 'curl -X POST "$URL"; http --offline https://preview.example.test'`},
		{"tmux session env feeds post", `tmux new-session -d -e URL=https://api.example.test/x 'curl -X POST "$URL"; http --offline https://preview.example.test'`},
		{"bwrap setenv feeds only preview", `bwrap --ro-bind / / --setenv URL https://preview.example.test sh -c 'http --offline "$URL"; curl -X POST https://api.example.test/x'`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
			if !mutating {
				t.Fatalf("mutating = false, want true for %q", tc.command)
			}
			if !slices.Equal(hosts, []string{"api.example.test"}) {
				t.Fatalf("hosts = %v, want [api.example.test] for %q", hosts, tc.command)
			}
		})
	}
}

// send-keys -H types hexadecimal bytes: the decoded destination must be
// retained for host collection even though the source text holds no URL.
func TestClassifyHTTPActionTmuxSendKeysHex(t *testing.T) {
	hexKeys := func(s string) string {
		enc := hex.EncodeToString([]byte(s))
		var keys []string
		for i := 0; i < len(enc); i += 2 {
			keys = append(keys, enc[i:i+2])
		}
		return strings.Join(keys, " ")
	}
	hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		"tmux send-keys -H "+hexKeys("curl -X POST https://api.example.test/x\r"), "")
	if !mutating || !slices.Contains(hosts, "api.example.test") {
		t.Fatalf("hosts = %v, mutating = %v, want api.example.test and true", hosts, mutating)
	}
	hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		"tmux send-keys -H "+hexKeys("http --offline https://preview.example.test; curl -X POST https://api.example.test/x\n"), "")
	if !mutating || !slices.Equal(hosts, []string{"api.example.test"}) {
		t.Fatalf("hosts = %v, mutating = %v, want [api.example.test] and true", hosts, mutating)
	}
	hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		"tmux send-keys -H "+hexKeys("curl -X POST https://api.example.test/x"), "")
	if mutating {
		t.Fatalf("hosts = %v, mutating = true, want false without a submission byte", hosts)
	}
}

// Nested launchers unwrap iteratively: each reading is a suffix of the
// previous argv, so a deep bwrap chain still classifies its command.
func TestClassifyHTTPActionNestedBwrap(t *testing.T) {
	command := strings.Repeat("bwrap --ro-bind / / ", 500) + "curl -X POST https://api.example.test/x"
	hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), command, "")
	if !mutating || !slices.Contains(hosts, "api.example.test") {
		t.Fatalf("hosts = %v, mutating = %v, want api.example.test and true", hosts, mutating)
	}
}
