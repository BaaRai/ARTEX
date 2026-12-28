package intercept

import (
	"encoding/json"
	"testing"
)

// TestClassifyHTTPActionCommandTextMutations pins the mutation lease for the
// programs that carry a command as text or as a trailing argv: ssh (remote
// command and command options), gdb (shell escapes and --args) and make
// ($(shell ...) and --eval recipes). The argv deny and ask rules already
// unwrap all three, but the stateful guard did not, so a POST behind any of
// them classified read-only: no baseline needed, no mutation lease, and its
// completion could be recorded as the read-only baseline for the host.
func TestClassifyHTTPActionCommandTextMutations(t *testing.T) {
	target := []string{"target.lab.local"}
	cases := []struct {
		name      string
		command   string
		wantMut   bool
		wantHosts []string
	}{
		// ssh: the remote command runs through the remote shell.
		{name: "ssh_quoted_post", command: `ssh deploy@jump.lab.local 'curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "ssh_argv_post", command: `ssh jump.lab.local curl -X POST https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "ssh_options_before_destination", command: `ssh -p 2222 -i key.pem jump.lab.local 'curl -d a=1 https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "ssh_option_after_destination", command: `ssh jump.lab.local -p 2222 'curl -X DELETE https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "ssh_dashdash_destination", command: `ssh -- jump.lab.local 'curl -X PUT https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "ssh_proxy_command", command: `ssh -o ProxyCommand='curl -X POST https://target.lab.local/api' jump.lab.local`, wantMut: true, wantHosts: target},
		{name: "ssh_remote_command_option", command: `ssh -oRemoteCommand='curl -X POST https://target.lab.local/api' jump.lab.local`, wantMut: true, wantHosts: target},
		{name: "ssh_behind_sudo", command: `sudo ssh jump.lab.local 'curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "ssh_inside_shell", command: `sh -c "ssh jump.lab.local 'curl -X POST https://target.lab.local/api'"`, wantMut: true, wantHosts: target},
		{name: "ssh_find_exec_child", command: `find . -exec ssh jump.lab.local 'curl -X POST https://target.lab.local/api' \;`, wantMut: true, wantHosts: target},
		{name: "ssh_get_stays_read", command: `ssh jump.lab.local 'curl -s https://target.lab.local/api'`, wantMut: false, wantHosts: target},
		{name: "ssh_no_command_stays_read", command: `ssh jump.lab.local`, wantMut: false},
		{name: "ssh_version_stays_read", command: `ssh -V`, wantMut: false},
		{name: "ssh_printed_remote_stays_read", command: `ssh jump.lab.local 'echo curl -X POST https://target.lab.local/api'`, wantMut: false},
		{name: "ssh_printed_locally_stays_read", command: `echo "ssh jump.lab.local 'curl -X POST https://target.lab.local/api'"`, wantMut: false},

		// gdb: shell escapes run locally, --args names the inferior.
		{name: "gdb_ex_shell_post", command: `gdb -batch -ex 'shell curl -X POST https://target.lab.local/api' ./prog`, wantMut: true, wantHosts: target},
		{name: "gdb_ex_bang_post", command: `gdb -batch -ex '!curl -d a=1 https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "gdb_eval_command_eq", command: `gdb --batch --eval-command='shell curl -X DELETE https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "gdb_iex_shell_post", command: `gdb -iex 'shell curl -X POST https://target.lab.local/api' -batch ./prog`, wantMut: true, wantHosts: target},
		{name: "gdb_second_ex_mutates", command: `gdb -batch -ex 'set pagination off' -ex 'shell curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "gdb_pipe_shell_post", command: `gdb -batch -ex 'pipe echo hi | curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "gdb_args_post", command: `gdb --args curl -X POST https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "gdb_ex_shell_get_stays_read", command: `gdb -batch -ex 'shell curl -s https://target.lab.local/api'`, wantMut: false, wantHosts: target},
		{name: "gdb_version_stays_read", command: `gdb --version`, wantMut: false},
		{name: "gdb_ex_print_stays_read", command: `gdb -batch -ex 'print 1' ./prog`, wantMut: false},
		{name: "gdb_printed_shell_stays_read", command: `gdb -batch -ex 'shell echo curl -X POST https://target.lab.local/api'`, wantMut: false},
		{name: "gdb_printed_locally_stays_read", command: `echo "gdb -ex 'shell curl -X POST https://target.lab.local/api'"`, wantMut: false},

		// make: $(shell ...) runs while the makefile is read, and an
		// --eval recipe is explicit command text. A plain target runs
		// recipes from a file the guard does not read, so it stays a
		// read, like any other opaque payload.
		{name: "make_eval_shell_post", command: `make --eval='x:=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_attached_shell_post", command: `make '-Ex:=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "gdb_find_exec_child", command: `find . -exec gdb -batch -ex 'shell curl -X POST https://target.lab.local/api' \;`, wantMut: true, wantHosts: target},
		{name: "make_find_exec_child", command: `find . -exec make --eval='x:=$(shell curl -X POST https://target.lab.local/api)' all \;`, wantMut: true, wantHosts: target},
		{name: "ssh_proxy_command_none_stays_read", command: `ssh -o ProxyCommand=none jump.lab.local`, wantMut: false},
		{name: "gdb_args_get_stays_read", command: `gdb --args curl -s https://target.lab.local/api`, wantMut: false, wantHosts: target},
		{name: "gdb_script_file_stays_read", command: `gdb -batch -x commands.gdb ./prog`, wantMut: false},
		{name: "make_target_shell_text_stays_read", command: `make '$(shell curl -X POST https://target.lab.local/api)'`, wantMut: false},
		{name: "ssh_proxy_find_exec_child", command: `find . -exec ssh -oProxyCommand='curl -X POST https://target.lab.local/api' jump.lab.local \;`, wantMut: true, wantHosts: target},
		{name: "gdb_eval_eq_find_exec_child", command: `find . -exec gdb --eval-command='shell curl -X POST https://target.lab.local/api' \;`, wantMut: true, wantHosts: target},
		{name: "make_assignment_find_exec_child", command: `find . -exec make 'X=$(shell curl -X POST https://target.lab.local/api)' all \;`, wantMut: true, wantHosts: target},
		{name: "gmake_assignment_shell_post", command: `gmake 'X=$(shell curl -d a=1 https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_recipe_post", command: `make --eval='x: ; curl -X POST https://target.lab.local/api' x`, wantMut: true, wantHosts: target},
		{name: "make_eval_tab_recipe_post", command: "make --eval='x:\n\tcurl -X POST https://target.lab.local/api' x", wantMut: true, wantHosts: target},
		{name: "make_eval_shell_get_stays_read", command: `make --eval='x:=$(shell curl -s https://target.lab.local/api)' all`, wantMut: false, wantHosts: target},
		{name: "make_target_stays_read", command: `make all`, wantMut: false},
		{name: "make_version_stays_read", command: `make --version`, wantMut: false},
		{name: "make_printed_shell_stays_read", command: `make 'X=$(shell echo curl -X POST https://target.lab.local/api)' all`, wantMut: false},
		{name: "make_printed_locally_stays_read", command: `echo 'make --eval=x:=$(shell curl -X POST https://target.lab.local/api)'`, wantMut: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mut := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mut != tc.wantMut {
				t.Fatalf("ClassifyHTTPAction(%q): mutating = %v, want %v (hosts=%v)", tc.command, mut, tc.wantMut, hosts)
			}
			if tc.wantHosts == nil {
				return
			}
			if len(hosts) != len(tc.wantHosts) {
				t.Fatalf("ClassifyHTTPAction(%q): hosts = %v, want %v", tc.command, hosts, tc.wantHosts)
			}
			for i, want := range tc.wantHosts {
				if hosts[i] != want {
					t.Fatalf("ClassifyHTTPAction(%q): hosts[%d] = %q, want %q (all=%v)", tc.command, i, hosts[i], want, hosts)
				}
			}
		})
	}
}
