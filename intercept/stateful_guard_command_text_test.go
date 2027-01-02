package intercept

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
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
	noHosts := []string{}
	// 32 read-only $(shell ...) bodies fill the extraction budget, so the
	// mutating 33rd body is discarded and the reading is incomplete.
	truncatedMake := `make --eval='x:=` + strings.Repeat(`$(shell curl -s https://target.lab.local/api)`, 32) +
		`$(shell curl -X POST https://target.lab.local/api)' all`
	nestedMake := `make --eval='x:=` + strings.Repeat(`$(shell `, 33) + `' all`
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
		{name: "ssh_no_command_stays_read", command: `ssh jump.lab.local`, wantMut: false, wantHosts: noHosts},
		{name: "ssh_version_stays_read", command: `ssh -V`, wantMut: false, wantHosts: noHosts},
		{name: "ssh_printed_remote_stays_read", command: `ssh jump.lab.local 'echo curl -X POST https://target.lab.local/api'`, wantMut: false, wantHosts: noHosts},
		{name: "ssh_printed_locally_stays_read", command: `echo "ssh jump.lab.local 'curl -X POST https://target.lab.local/api'"`, wantMut: false, wantHosts: noHosts},

		// gdb: shell escapes run locally, --args names the inferior.
		{name: "gdb_ex_shell_post", command: `gdb -batch -ex 'shell curl -X POST https://target.lab.local/api' ./prog`, wantMut: true, wantHosts: target},
		{name: "gdb_ex_bang_post", command: `gdb -batch -ex '!curl -d a=1 https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "gdb_eval_command_eq", command: `gdb --batch --eval-command='shell curl -X DELETE https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "gdb_iex_shell_post", command: `gdb -iex 'shell curl -X POST https://target.lab.local/api' -batch ./prog`, wantMut: true, wantHosts: target},
		{name: "gdb_second_ex_mutates", command: `gdb -batch -ex 'set pagination off' -ex 'shell curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "gdb_pipe_shell_post", command: `gdb -batch -ex 'pipe echo hi | curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "gdb_args_post", command: `gdb --args curl -X POST https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "gdb_ex_shell_get_stays_read", command: `gdb -batch -ex 'shell curl -s https://target.lab.local/api'`, wantMut: false, wantHosts: target},
		{name: "gdb_version_stays_read", command: `gdb --version`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_ex_print_stays_read", command: `gdb -batch -ex 'print 1' ./prog`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_printed_shell_stays_read", command: `gdb -batch -ex 'shell echo curl -X POST https://target.lab.local/api'`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_printed_locally_stays_read", command: `echo "gdb -ex 'shell curl -X POST https://target.lab.local/api'"`, wantMut: false, wantHosts: noHosts},

		// make: $(shell ...) runs while the makefile is read, and an
		// --eval recipe is explicit command text. A plain target runs
		// recipes from a file the guard does not read, so it stays a
		// read, like any other opaque payload.
		{name: "make_eval_shell_post", command: `make --eval='x:=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_attached_shell_post", command: `make '-Ex:=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "gdb_find_exec_child", command: `find . -exec gdb -batch -ex 'shell curl -X POST https://target.lab.local/api' \;`, wantMut: true, wantHosts: target},
		{name: "make_find_exec_child", command: `find . -exec make --eval='x:=$(shell curl -X POST https://target.lab.local/api)' all \;`, wantMut: true, wantHosts: target},
		{name: "ssh_proxy_command_none_stays_read", command: `ssh -o ProxyCommand=none jump.lab.local`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_args_get_stays_read", command: `gdb --args curl -s https://target.lab.local/api`, wantMut: false, wantHosts: target},
		{name: "gdb_script_file_stays_read", command: `gdb -batch -x commands.gdb ./prog`, wantMut: false, wantHosts: noHosts},
		{name: "make_target_shell_text_stays_read", command: `make '$(shell curl -X POST https://target.lab.local/api)'`, wantMut: false, wantHosts: noHosts},
		{name: "ssh_proxy_find_exec_child", command: `find . -exec ssh -oProxyCommand='curl -X POST https://target.lab.local/api' jump.lab.local \;`, wantMut: true, wantHosts: target},
		{name: "gdb_eval_eq_find_exec_child", command: `find . -exec gdb --eval-command='shell curl -X POST https://target.lab.local/api' \;`, wantMut: true, wantHosts: target},
		{name: "make_assignment_find_exec_child", command: `find . -exec make 'X=$(shell curl -X POST https://target.lab.local/api)' all \;`, wantMut: true, wantHosts: target},
		{name: "gmake_assignment_shell_post", command: `gmake 'X=$(shell curl -d a=1 https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_recipe_post", command: `make --eval='x: ; curl -X POST https://target.lab.local/api' x`, wantMut: true, wantHosts: target},
		{name: "make_eval_tab_recipe_post", command: "make --eval='x:\n\tcurl -X POST https://target.lab.local/api' x", wantMut: true, wantHosts: target},
		{name: "make_eval_shell_get_stays_read", command: `make --eval='x:=$(shell curl -s https://target.lab.local/api)' all`, wantMut: false, wantHosts: target},
		{name: "make_target_stays_read", command: `make all`, wantMut: false, wantHosts: noHosts},
		{name: "make_version_stays_read", command: `make --version`, wantMut: false, wantHosts: noHosts},
		{name: "make_printed_shell_stays_read", command: `make 'X=$(shell echo curl -X POST https://target.lab.local/api)' all`, wantMut: false, wantHosts: noHosts},
		{name: "make_printed_locally_stays_read", command: `echo 'make --eval=x:=$(shell curl -X POST https://target.lab.local/api)'`, wantMut: false, wantHosts: noHosts},

		// Review round: a separate -o value the child splitter spread over
		// several words, gdb options after the positional program, make
		// extraction truncation, make option operands and assignment
		// operators, make comments and simply expanded assignments, and
		// each reading judged in its own context so a printed request or
		// the ssh transport host is not charged to another reading.
		{name: "ssh_proxy_separate_find_exec_child", command: `find . -exec ssh -o ProxyCommand='curl -X POST https://target.lab.local/api' jump.lab.local \;`, wantMut: true, wantHosts: target},
		{name: "ssh_plain_option_find_exec_child_stays_read", command: `find . -exec ssh -o Compression=yes jump.lab.local \;`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_options_after_positional", command: `gdb ./prog -ex 'shell curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "gdb_dashdash_positional_stays_read", command: `gdb -- ./prog -ex 'shell curl -X POST https://target.lab.local/api'`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_positional_args_are_arguments", command: `gdb ./prog --args curl -X POST https://target.lab.local/api`, wantMut: false, wantHosts: noHosts},
		{name: "make_truncated_shell_bodies_mutate", command: truncatedMake, wantMut: true, wantHosts: target},
		{name: "make_nested_shell_openers_mutate", command: nestedMake, wantMut: true, wantHosts: noHosts},
		{name: "make_truncated_find_exec_child", command: `find . -exec ` + truncatedMake + ` \;`, wantMut: true, wantHosts: target},
		{name: "make_file_operand_stays_read", command: `make --file 'X=$(shell curl -X POST https://target.lab.local/api)'`, wantMut: false, wantHosts: noHosts},
		{name: "make_directory_operand_stays_read", command: `make -C 'X=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: false, wantHosts: noHosts},
		{name: "make_include_dir_operand_stays_read", command: `make --include-dir 'X=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: false, wantHosts: noHosts},
		{name: "make_bundled_file_operand_stays_read", command: `make -kf 'X=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: false, wantHosts: noHosts},
		{name: "make_assignment_after_file_operand", command: `make -f Makefile 'X:=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_coloneq_assignment_post", command: `make 'X:=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_double_coloneq_assignment_post", command: `make 'X::=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_triple_coloneq_assignment_post", command: `make 'X:::=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_bang_assignment_post", command: `make 'X!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_question_assignment_post", command: `make 'X?=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_plus_assignment_post", command: `make 'X+=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_coloneq_assignment_find_exec_child", command: `find . -exec make 'X:=$(shell curl -X POST https://target.lab.local/api)' all \;`, wantMut: true, wantHosts: target},
		{name: "make_bang_assignment_find_exec_child", command: `find . -exec make 'X!=curl -X POST https://target.lab.local/api' all \;`, wantMut: true, wantHosts: target},
		{name: "make_eval_comment_stays_read", command: `make --eval='# x: ; curl -X POST https://target.lab.local/api'`, wantMut: false, wantHosts: noHosts},
		{name: "make_eval_comment_shell_stays_read", command: `make --eval='# $(shell curl -X POST https://target.lab.local/api)' all`, wantMut: false, wantHosts: noHosts},
		{name: "make_eval_simply_expanded_semi_stays_read", command: `make --eval='X:=abc; curl -X POST https://target.lab.local/api'`, wantMut: false, wantHosts: noHosts},
		{name: "make_eval_bang_post", command: `make --eval='X!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "gdb_printed_escape_and_args_get_stay_read", command: `gdb -ex 'shell echo curl -X POST https://printed.lab.local/' --args curl -s https://target.lab.local/api`, wantMut: false, wantHosts: target},
		{name: "ssh_ip_transport_post", command: `ssh user@192.0.2.1 'curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "ssh_uri_transport_post", command: `ssh ssh://jump.lab.local 'curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "ssh_ip_no_command_stays_read", command: `ssh user@192.0.2.1`, wantMut: false, wantHosts: noHosts},
		{name: "ssh_get_and_direct_get_keep_both_hosts", command: `ssh user@192.0.2.1 'curl -s https://target.lab.local/api'; curl -s https://other.lab.local/api`, wantMut: false, wantHosts: []string{"target.lab.local", "other.lab.local"}},
		{name: "printed_statement_and_ssh_get_keep_payload_host", command: `echo https://printed.lab.local/; ssh user@192.0.2.1 'curl -s https://target.lab.local/api'`, wantMut: false, wantHosts: target},
		{name: "gdb_prefix_assignment_host", command: `URL=https://target.lab.local gdb -batch -ex 'shell curl -X POST $URL'`, wantMut: true, wantHosts: target},
		{name: "gdb_printed_escape_and_args_get_find_exec_child", command: `find . -exec gdb -ex 'shell echo curl -X POST https://printed.lab.local/' --args curl -s https://target.lab.local/api \;`, wantMut: false},
		{name: "ssh_proxy_separate_parallel_child", command: `parallel ssh -o ProxyCommand='curl -X POST https://target.lab.local/api' jump.lab.local ::: x`, wantMut: true, wantHosts: target},
		{name: "ssh_proxy_quoted_whole_find_exec_child", command: `find . -exec ssh -o 'ProxyCommand=curl -X POST https://target.lab.local/api' jump.lab.local \;`, wantMut: true, wantHosts: target},
		{name: "make_eval_quoted_hash_recipe_post", command: `make --eval='x: ; echo "# note" ; curl -X POST https://target.lab.local/api' x`, wantMut: true, wantHosts: target},

		// Second review round: decoded argument boundaries, digit-led
		// and stacked-modifier make assignments, shell positional hosts
		// in a converted inferior, non-HTTP exclusions and adb in a
		// converted inferior, and printed output feeding an HTTP
		// pipeline consumer.
		{name: "ssh_option_apostrophe_keeps_remote_post", command: `ssh -o "ProxyCommand=nc %h %p # proxy's note" jump.lab.local 'curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "ssh_attached_option_apostrophe_keeps_remote_post", command: `ssh -o"ProxyCommand=nc %h %p # proxy's note" jump.lab.local 'curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "make_file_apostrophe_keeps_assignment_post", command: `make -f "O'Brien.mk" 'X:=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "gdb_program_apostrophe_keeps_escape_post", command: `gdb "it's.prog" -ex 'shell curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "make_digit_led_bang_assignment_post", command: `make '1!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_digit_led_bang_assignment_post", command: `make --eval='1!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_stacked_modifiers_bang_post", command: `make --eval='export override X!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "gdb_args_shell_positional_host_post", command: `gdb --args sh -c 'curl -X POST "$1"' sh https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "gdb_args_shell_positional_host_get", command: `gdb --args sh -c 'curl -s "$1"' sh https://target.lab.local/api`, wantMut: false, wantHosts: target},
		{name: "gdb_args_shell_printed_positional_stays_read", command: `gdb --args sh -c 'echo "$1"' sh https://target.lab.local/api`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_args_httpie_offline_stays_read", command: `gdb --args http --offline https://target.lab.local/api`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_args_sqlmap_direct_stays_read", command: `gdb --args sqlmap -d mysql://user:pass@target.lab.local/db`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_args_adb_shell_post", command: `gdb --args adb shell curl -X POST https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "gdb_args_adb_deeplink_stays_read", command: `gdb --args adb shell am start -a android.intent.action.VIEW -d https://target.lab.local/api`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_args_ssh_no_command_stays_read", command: `gdb --args ssh jump.lab.local`, wantMut: false, wantHosts: noHosts},
		{name: "echo_pipe_xargs_curl_post", command: `echo https://target.lab.local/api | xargs curl -X POST`, wantMut: true, wantHosts: target},
		{name: "printf_pipe_curl_config_post", command: `printf 'url=%s\n' https://target.lab.local/api | curl -X POST -K -`, wantMut: true, wantHosts: target},
		{name: "echo_pipe_cat_stays_read", command: `echo https://target.lab.local/api | cat`, wantMut: false, wantHosts: noHosts},
		{name: "echo_pipe_xargs_curl_get", command: `echo https://target.lab.local/api | xargs curl -s`, wantMut: false, wantHosts: target},
		{name: "make_file_apostrophe_find_exec_child", command: `find . -exec make -f "O'Brien.mk" 'X:=$(shell curl -X POST https://target.lab.local/api)' all \;`, wantMut: true, wantHosts: target},

		// Third review round: a quoted shell payload in a find child
		// rejoins before the gdb inferior is classified, request text
		// on stdin or in a redirected file keeps its destination when
		// a converted or direct HTTP invocation consumes it, and
		// unused printed text stays excluded either way.
		{name: "gdb_args_shell_quoted_find_exec_child", command: `find . -exec gdb --args sh -c 'curl -X POST https://target.lab.local/api' \;`, wantMut: true, wantHosts: target},
		{name: "gdb_args_shell_combined_flags_find_exec_child", command: `find . -exec gdb --args sh -ec 'curl -X POST https://target.lab.local/api' \;`, wantMut: true, wantHosts: target},
		{name: "gdb_args_shell_command_eq_find_exec_child", command: `find . -exec gdb --args sh --command='curl -X POST https://target.lab.local/api' \;`, wantMut: true, wantHosts: target},
		{name: "gdb_args_shell_positional_find_exec_child", command: `find . -exec gdb --args sh -c 'curl -X POST "$1"' sh https://target.lab.local/api \;`, wantMut: true, wantHosts: target},
		{name: "gdb_args_shell_printed_find_exec_child_stays_read", command: `find . -exec gdb --args sh -c 'echo curl -X POST https://target.lab.local/api' \;`, wantMut: false, wantHosts: noHosts},
		{name: "ssh_curl_config_stdin_heredoc_post", command: "ssh user@192.0.2.1 curl -X POST -K - <<'EOF'\nurl = \"https://target.lab.local/api\"\nEOF", wantMut: true, wantHosts: target},
		{name: "ssh_quoted_curl_config_stdin_heredoc_post", command: "ssh user@192.0.2.1 'curl -X POST --config=-' <<'EOF'\nurl = \"https://target.lab.local/api\"\nEOF", wantMut: true, wantHosts: target},
		{name: "ssh_wget_input_stdin_heredoc_post", command: "ssh user@192.0.2.1 'wget --post-data=x -i -' <<'EOF'\nhttps://target.lab.local/api\nEOF", wantMut: true, wantHosts: target},
		{name: "ssh_unused_heredoc_stays_excluded", command: "ssh user@192.0.2.1 'curl -X POST https://target.lab.local/api' <<'EOF'\nurl = \"https://printed.lab.local/api\"\nEOF", wantMut: true, wantHosts: target},
		{name: "ssh_heredoc_to_cat_stays_read", command: "ssh user@192.0.2.1 cat <<'EOF'\nurl = \"https://target.lab.local/api\"\nEOF", wantMut: false, wantHosts: noHosts},
		{name: "echo_config_file_curl_post", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "printf_append_config_file_curl_post", command: `printf 'url = "https://target.lab.local/api"\n' >> ./req.cfg; curl -X POST --config=req.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_input_file_wget_get", command: `echo https://target.lab.local/api > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: target},
		{name: "echo_config_file_overwritten_keeps_last", command: `echo 'url = "https://printed.lab.local/api"' > req.cfg; echo 'url = "https://target.lab.local/api"' > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_config_file_unused_stays_read", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; cat req.cfg`, wantMut: false, wantHosts: noHosts},
		{name: "echo_config_file_output_target_stays_excluded", command: `echo 'url = "https://printed.lab.local/api"' > req.cfg; curl -X POST -o req.cfg https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "echo_config_file_after_consumer_stays_excluded", command: `curl -X POST -K req.cfg; echo 'url = "https://target.lab.local/api"' > req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "make_eval_dot_led_bang_post", command: `make --eval='.x!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_dot_led_bang_post", command: `make '.x!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_dot_led_shell_post", command: `make --eval='.x:=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},

		// Fourth review round: printed request files keep their
		// destination across equivalent and unresolved paths, quoted
		// filenames and bundled or abbreviated client options, while
		// literal body values, non-consuming commands, remote files,
		// truncating writes and unused variable contents stay
		// excluded. Stdin from a file or here-string, variable
		// contents, conditional writes and nested local shells keep
		// the destination they actually feed.
		{name: "echo_config_dotdot_consumer_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; curl -X POST -K a/../req.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_config_pwd_producer_post", command: `echo 'url=https://target.lab.local/api' > $PWD/req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_config_pwd_consumer_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; curl -X POST -K ${PWD}/req.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_config_absolute_producer_post", command: `echo 'url=https://target.lab.local/api' > /work/req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_config_variable_dir_producer_post", command: `echo 'url=https://target.lab.local/api' > $DIR/req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_config_distinct_dirs_stay_excluded", command: `echo 'url=https://target.lab.local/api' > a/req.cfg; curl -X POST -K b/req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "echo_config_quoted_space_filename_post", command: `echo 'url = "https://target.lab.local/api"' > 'request config'; curl -X POST -K 'request config'`, wantMut: true, wantHosts: target},
		{name: "echo_urls_literal_data_value_stays_excluded", command: `echo https://printed.lab.local/api > urls.txt; curl -d urls.txt https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "echo_urls_at_data_file_post", command: `echo https://target.lab.local/api > urls.txt; curl -d @urls.txt`, wantMut: true, wantHosts: target},
		{name: "echo_urls_data_raw_at_stays_literal", command: `echo https://printed.lab.local/api > urls.txt; curl --data-raw @urls.txt https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "echo_urls_data_binary_at_file_post", command: `echo https://target.lab.local/api > urls.txt; curl --data-binary @urls.txt`, wantMut: true, wantHosts: target},
		{name: "echo_urls_form_at_file_post", command: `echo https://target.lab.local/api > urls.txt; curl -F f=@urls.txt https://other.lab.local/api`, wantMut: true, wantHosts: []string{"target.lab.local", "other.lab.local"}},
		{name: "echo_urls_form_literal_stays_excluded", command: `echo https://printed.lab.local/api > urls.txt; curl -F f=urls.txt https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "echo_config_bundled_short_post", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; curl -X POST -sK req.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_config_bundled_attached_post", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; curl -X POST -sKreq.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_config_abbreviated_long_post", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; curl -X POST --conf req.cfg`, wantMut: true, wantHosts: target},
		{name: "echo_config_output_named_k_stays_excluded", command: `echo 'url = "https://printed.lab.local/api"' > K; curl -X POST -oK https://target.lab.local/api`, wantMut: true, wantHosts: target},
		{name: "ssh_echo_config_stdin_heredoc_stays_read", command: "ssh jump 'echo -K -' <<'EOF'\nhttps://target.lab.local/api\nEOF", wantMut: false, wantHosts: noHosts},
		{name: "nested_shell_echo_config_file_stays_read", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; sh -c 'echo -K req.cfg'`, wantMut: false, wantHosts: noHosts},
		{name: "ssh_echo_config_file_stays_read", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; ssh jump 'echo -K req.cfg'`, wantMut: false, wantHosts: noHosts},
		{name: "ssh_curl_config_stdin_file_post", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; ssh jump 'curl -X POST -K -' < req.cfg`, wantMut: true, wantHosts: target},
		{name: "gdb_args_curl_config_stdin_file_post", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; gdb --args curl -X POST -K - < req.cfg`, wantMut: true, wantHosts: target},
		{name: "ssh_curl_config_here_string_post", command: `ssh jump 'curl -X POST -K -' <<< 'url = "https://target.lab.local/api"'`, wantMut: true, wantHosts: target},
		{name: "direct_curl_config_here_string_post", command: `curl -X POST -K - <<< 'url = "https://target.lab.local/api"'`, wantMut: true, wantHosts: target},
		{name: "gdb_shell_curl_config_stdin_file_post", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; gdb -batch -ex 'shell curl -X POST -K -' < req.cfg`, wantMut: true, wantHosts: target},
		{name: "ssh_wget_input_remote_file_stays_read", command: `echo https://target.lab.local/api > urls.txt; ssh jump 'wget -i urls.txt'`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_args_wget_input_local_file_get", command: `echo https://target.lab.local/api > urls.txt; gdb --args wget -i urls.txt`, wantMut: false, wantHosts: target},
		{name: "make_shell_wget_input_local_file_get", command: `echo https://target.lab.local/api > urls.txt; make --eval='x:=$(shell wget -i urls.txt)' all`, wantMut: false, wantHosts: target},
		{name: "ssh_proxy_wget_input_local_file_get", command: `echo https://target.lab.local/api > urls.txt; ssh -o ProxyCommand='wget -i urls.txt' jump`, wantMut: false, wantHosts: target},
		{name: "echo_urls_truncated_by_colon_stays_read", command: `echo https://target.lab.local/api > urls.txt; : > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "echo_urls_truncated_by_redirect_stays_read", command: `echo https://target.lab.local/api > urls.txt; > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "echo_urls_truncated_by_cat_stays_read", command: `echo https://target.lab.local/api > urls.txt; cat /dev/null > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "echo_urls_conditional_truncate_keeps_host", command: `echo https://target.lab.local/api > urls.txt; false && : > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "echo_urls_append_keeps_host", command: `echo https://target.lab.local/api > urls.txt; : >> urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: target},
		{name: "variable_config_file_curl_post", command: `CFG='url = "https://target.lab.local/api"'; echo "$CFG" > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "variable_config_file_unused_stays_read", command: `CFG='url = "https://target.lab.local/api"'; echo "$CFG" > req.cfg; cat req.cfg`, wantMut: false, wantHosts: noHosts},
		{name: "echo_config_conditional_overwrite_keeps_host", command: `echo 'url = "https://target.lab.local/api"' > req.cfg; false && echo '' > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "nested_shell_write_outer_curl_post", command: `bash -c "echo 'url=https://target.lab.local/api' > req.cfg"; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "outer_write_nested_shell_curl_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; bash -c 'curl -X POST -K req.cfg'`, wantMut: true, wantHosts: target},
		{name: "nested_shell_cd_write_outer_curl_stays_excluded", command: `bash -c "cd sub; echo 'url=https://target.lab.local/api' > req.cfg"; curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "nested_shell_cd_write_subdir_curl_post", command: `bash -c "cd sub; echo 'url=https://target.lab.local/api' > req.cfg"; curl -X POST -K sub/req.cfg`, wantMut: true, wantHosts: target},
		{name: "ssh_remote_write_local_curl_stays_excluded", command: `ssh jump "echo 'url=https://target.lab.local/api' > req.cfg"; curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "echo_config_output_overwrite_possible_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; curl -s -o req.cfg https://other.lab.local/api; curl -X POST -K req.cfg`, wantMut: true, wantHosts: []string{"target.lab.local", "other.lab.local"}},
		{name: "cat_heredoc_config_curl_post", command: "cat > req.cfg <<'EOF'\nurl = \"https://target.lab.local/api\"\nEOF\ncurl -X POST -K req.cfg", wantMut: true, wantHosts: target},
		{name: "nested_shell_echo_stdin_heredoc_stays_read", command: "sh -c 'echo -K -' <<'EOF'\nhttps://target.lab.local/api\nEOF", wantMut: false, wantHosts: noHosts},

		// Fifth review round: gdb readings keep execution order and
		// share file state, make names may carry punctuation, a
		// printed file keeps the assignment that produced it, alias
		// writes after an exact record still count, stdin redirects
		// resolve by descriptor, output option scanning consumes
		// non-output operands in the client's own table, converted
		// readings resolve against their directory option, a named
		// output file is only a possible overwrite, a parsed host
		// list is authoritative, and a path whose equivalence a
		// symlink could break retains possible contents.
		{name: "gdb_shell_escape_before_run_config_post", command: `gdb -batch -ex 'shell echo url=https://target.lab.local/api > req.cfg' -ex run --args curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "gdb_shell_escape_after_run_stays_excluded", command: `gdb -batch -ex run -ex 'shell echo url=https://target.lab.local/api > req.cfg' --args curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "gdb_shell_escapes_share_config_post", command: `gdb -batch -ex 'shell echo url=https://target.lab.local/api > req.cfg' -ex 'shell curl -X POST -K req.cfg'`, wantMut: true, wantHosts: target},
		{name: "make_punctuation_bang_assignment_post", command: `make 'a+b!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_punctuation_bang_assignment_post", command: `make --eval='a+b!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_punctuation_target_stays_read", command: `make 'a+b'`, wantMut: false, wantHosts: noHosts},
		{name: "make_punctuation_printed_bang_stays_read", command: `make 'a+b!=echo curl -X POST https://target.lab.local/api' all`, wantMut: false, wantHosts: noHosts},
		{name: "variable_config_reassigned_after_write_post", command: `CFG='url=https://target.lab.local/api'; echo "$CFG" > req.cfg; CFG=''; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "variable_config_assigned_after_write_stays_excluded", command: `echo "$CFG" > req.cfg; CFG='url=https://target.lab.local/api'; curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "nested_shell_variable_config_reassigned_post", command: `CFG='url=https://target.lab.local/api'; sh -c 'echo "$CFG" > req.cfg'; CFG=''; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "alias_write_after_exact_record_post", command: `DIR=.; echo '' > req.cfg; echo 'url=https://target.lab.local/api' > $DIR/req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "alias_write_before_exact_truncate_stays_excluded", command: `echo 'url=https://target.lab.local/api' > $DIR/req.cfg; echo '' > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "ssh_config_stdin_fd3_devnull_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; ssh jump 'curl -X POST -K -' < req.cfg 3< /dev/null`, wantMut: true, wantHosts: target},
		{name: "ssh_config_stdin_dup_fd3_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; ssh jump 'curl -X POST -K -' 3< req.cfg <&3`, wantMut: true, wantHosts: target},
		{name: "direct_config_stdin_fd3_devnull_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; curl -X POST -K - < req.cfg 3< /dev/null`, wantMut: true, wantHosts: target},
		{name: "ssh_config_stdin_replaced_devnull_stays_excluded", command: `echo 'url=https://target.lab.local/api' > req.cfg; ssh jump 'curl -X POST -K -' < req.cfg < /dev/null`, wantMut: true, wantHosts: noHosts},
		{name: "curl_header_operand_not_output_get", command: `echo https://target.lab.local/api > urls.txt; curl -s -H -ourls.txt https://other.lab.local/api; wget -i urls.txt`, wantMut: false, wantHosts: []string{"target.lab.local", "other.lab.local"}},
		{name: "curl_long_header_operand_not_output_get", command: `echo https://target.lab.local/api > urls.txt; curl -s --header -ourls.txt https://other.lab.local/api; wget -i urls.txt`, wantMut: false, wantHosts: []string{"target.lab.local", "other.lab.local"}},
		{name: "wget_continue_output_possible_get", command: `echo https://target.lab.local/api > urls.txt; wget -cO urls.txt https://other.lab.local/api; wget -i urls.txt`, wantMut: false, wantHosts: []string{"other.lab.local"}},
		{name: "curl_cookie_jar_operand_not_output_get", command: `echo https://target.lab.local/api > urls.txt; curl -s -c -ourls.txt https://other.lab.local/api; wget -i urls.txt`, wantMut: false, wantHosts: []string{"target.lab.local", "other.lab.local"}},
		{name: "gdb_cd_subdir_config_post", command: `echo 'url=https://target.lab.local/api' > sub/req.cfg; gdb --cd=sub --args curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "gdb_cd_distinct_dir_stays_excluded", command: `echo 'url=https://target.lab.local/api' > sub/req.cfg; gdb --cd=other --args curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "make_directory_subdir_config_post", command: `echo 'url=https://target.lab.local/api' > sub/req.cfg; make -C sub --eval='x: ; curl -X POST -K req.cfg' x`, wantMut: true, wantHosts: target},
		{name: "make_directory_write_outer_consumer_post", command: `make -C sub --eval='x: ; echo url=https://target.lab.local/api > req.cfg' x; curl -X POST -K sub/req.cfg`, wantMut: true, wantHosts: target},
		{name: "gdb_args_output_overwrite_possible_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; gdb --args curl -s -o req.cfg https://other.lab.local/api; curl -X POST -K req.cfg`, wantMut: true, wantHosts: []string{"other.lab.local", "target.lab.local"}},
		{name: "output_overwrite_possible_get_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; curl -s -o urls.txt https://other.lab.local/api; wget -i urls.txt`, wantMut: false, wantHosts: []string{"other.lab.local"}},
		{name: "comment_url_stays_read", command: `true # https://target.lab.local/api`, wantMut: false, wantHosts: noHosts},
		{name: "curl_get_comment_url_stays_excluded", command: `curl -s https://target.lab.local/api # https://printed.lab.local/api`, wantMut: false, wantHosts: target},
		{name: "symlink_dotdot_invalidate_possible_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; : > a/../req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "symlink_dotdot_invalidate_possible_get_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; : > a/../urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "symlink_dotdot_write_possible_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; echo '' > a/../req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},

		// Sixth review round: make names may carry parentheses,
		// an append does not supersede an alias record, and an
		// uncertain path may name a file in another directory.
		{name: "make_paren_bang_assignment_post", command: `make 'a(b)!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_paren_bang_assignment_post", command: `make --eval='a(b)!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_unbalanced_open_bang_assignment_post", command: `make 'a(b!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_unbalanced_close_bang_assignment_post", command: `make 'a)b!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_unbalanced_open_bang_post", command: `make --eval='a(b!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_computed_name_bang_assignment_post", command: `make 'X=a' '$(X)!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_shell_in_name_assignment_post", command: `make '$(shell curl -X POST https://target.lab.local/api)=x' all`, wantMut: true, wantHosts: target},
		{name: "make_paren_shell_value_post", command: `make 'a(b)=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_target_specific_paren_bang_post", command: `make --eval='all: a(b)!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_target_specific_bang_post", command: `make --eval='all: X!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_target_specific_shell_value_post", command: `make --eval='all: X:=$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_double_colon_target_specific_bang_post", command: `make --eval='all:: X!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_multi_target_specific_bang_post", command: `make --eval='all other: X!=curl -X POST https://target.lab.local/api' all`, wantMut: true, wantHosts: target},
		{name: "make_paren_target_stays_read", command: `make 'a(b)'`, wantMut: false, wantHosts: noHosts},
		{name: "make_paren_printed_bang_stays_read", command: `make 'a(b)!=echo curl -X POST https://target.lab.local/api' all`, wantMut: false, wantHosts: noHosts},
		{name: "make_eval_paren_comment_stays_read", command: `make --eval='# a(b)!=curl -X POST https://target.lab.local/api' all`, wantMut: false, wantHosts: noHosts},
		{name: "make_paren_file_operand_stays_read", command: `make -f 'a(b)!=curl -X POST https://target.lab.local/api' all`, wantMut: false, wantHosts: noHosts},
		{name: "make_eval_target_specific_printed_stays_read", command: `make --eval='all: X!=echo curl -X POST https://target.lab.local/api' all`, wantMut: false, wantHosts: noHosts},
		{name: "alias_write_then_exact_append_post", command: `DIR=.; echo '' > req.cfg; echo 'url=https://target.lab.local/api' > $DIR/req.cfg; echo '' >> req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "alias_write_then_conditional_exact_truncate_post", command: `echo 'url=https://target.lab.local/api' > $DIR/req.cfg; true && echo '' > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "alias_write_then_exact_append_then_truncate_stays_excluded", command: `DIR=.; echo 'url=https://target.lab.local/api' > $DIR/req.cfg; echo '' >> req.cfg; echo '' > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "symlink_dotdot_producer_other_dir_post", command: `echo 'url=https://target.lab.local/api' > a/../req.cfg; curl -X POST -K other/req.cfg`, wantMut: true, wantHosts: target},
		{name: "symlink_dotdot_consumer_other_dir_producer_post", command: `echo 'url=https://target.lab.local/api' > other/req.cfg; curl -X POST -K a/../req.cfg`, wantMut: true, wantHosts: target},
		{name: "symlink_dotdot_append_producer_other_dir_post", command: `echo 'url=https://target.lab.local/api' >> a/../req.cfg; curl -X POST -K other/req.cfg`, wantMut: true, wantHosts: target},
		{name: "symlink_dotdot_producer_then_exact_truncate_other_dir_post", command: `echo 'url=https://target.lab.local/api' > a/../req.cfg; echo '' > req.cfg; curl -X POST -K other/req.cfg`, wantMut: true, wantHosts: target},
		{name: "symlink_dotdot_producer_then_exact_truncate_exact_stays_excluded", command: `echo 'url=https://target.lab.local/api' > a/../req.cfg; echo '' > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "symlink_dotdot_invalidate_other_dir_possible_post", command: `echo 'url=https://target.lab.local/api' > other/req.cfg; : > a/../req.cfg; curl -X POST -K other/req.cfg`, wantMut: true, wantHosts: target},
		{name: "exact_other_dir_stays_excluded", command: `echo 'url=https://target.lab.local/api' > other/req.cfg; curl -X POST -K sub/req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "symlink_dotdot_producer_other_dir_get_stays_excluded", command: `echo https://target.lab.local/api > a/../urls.txt; wget -i other/urls.txt`, wantMut: false, wantHosts: noHosts},

		// An indeterminate directory is a possible match only: a
		// mutating consumer still charges it, a read-only one does
		// not credit it as an established read.
		{name: "indeterminate_consumer_dir_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; curl -X POST -K $DIR/req.cfg`, wantMut: true, wantHosts: target},
		{name: "indeterminate_consumer_dir_get_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; wget -i $DIR/urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "indeterminate_producer_dir_post", command: `echo 'url=https://target.lab.local/api' > $DIR/req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "indeterminate_producer_dir_get_stays_excluded", command: `echo https://target.lab.local/api > $DIR/urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "alias_beside_exact_get_stays_excluded", command: `echo '' > urls.txt; echo https://target.lab.local/api > $DIR/urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "absolute_producer_relative_consumer_post", command: `echo 'url=https://target.lab.local/api' > /work/req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "absolute_producer_relative_consumer_get_stays_excluded", command: `echo https://target.lab.local/api > /work/urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "relative_producer_absolute_consumer_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; curl -X POST -K /work/req.cfg`, wantMut: true, wantHosts: target},
		{name: "relative_producer_absolute_consumer_get_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; wget -i /work/urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "same_indeterminate_dir_get_stays_excluded", command: `echo https://target.lab.local/api > $DIR/urls.txt; wget -i $DIR/urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "gdb_cd_unknown_dir_config_post", command: `echo 'url=https://target.lab.local/api' > sub/req.cfg; gdb --cd=$DIR --args curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "make_directory_eq_write_outer_consumer_post", command: `make --directory=sub --eval='x: ; echo url=https://target.lab.local/api > req.cfg' x; curl -X POST -K sub/req.cfg`, wantMut: true, wantHosts: target},
		{name: "variable_config_reassigned_other_after_write_post", command: `CFG='url=https://target.lab.local/api'; echo "$CFG" > req.cfg; CFG='url=https://other.lab.local/api'; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},

		// CodeRabbit round on this PR: make assignments keep source
		// order, an unresolved exact match stays possible, each
		// appended write captures its own variable dependency,
		// conditional writes are possible contents, a depth-exhausted
		// converted HTTP client is not a confirmed read, raw
		// transports consume printed requests, upstream pipeline
		// contents reach a later stage, tee operands and duplicated
		// stdout descriptors record their files, and a converted
		// find or parallel child keeps its resolved hosts.
		{name: "make_eval_bang_producer_before_shell_consumer_post", command: "make --eval='X!=echo url=https://target.lab.local/api > req.cfg\nY:=$(shell curl -X POST -K req.cfg)\nall:;' all", wantMut: true, wantHosts: target},
		{name: "make_eval_shell_consumer_before_bang_producer_stays_excluded", command: "make --eval='Y:=$(shell curl -X POST -K req.cfg)\nX!=echo url=https://target.lab.local/api > req.cfg\nall:;' all", wantMut: true, wantHosts: noHosts},
		{name: "make_eval_multiline_shell_producer_post", command: "make --eval='X:=$(shell echo url=https://target.lab.local/api > req.cfg\n)\nY!=curl -X POST -K req.cfg\nall:;' all", wantMut: true, wantHosts: target},
		{name: "make_eval_multiline_shell_consumer_post", command: "make --eval='X!=echo url=https://target.lab.local/api > req.cfg\nY:=$(shell curl -X POST -K req.cfg;\necho done)\nall:;' all", wantMut: true, wantHosts: target},
		{name: "make_eval_bang_shell_expansion_producer_post", command: "make --eval='X!=$(shell echo url=https://target.lab.local/api > req.cfg) curl -X POST -K req.cfg\nall:;' all", wantMut: true, wantHosts: target},
		{name: "make_eval_recipe_after_assignment_producer_post", command: "make --eval='X!=echo url=https://target.lab.local/api > req.cfg\nall: ; curl -X POST -K req.cfg' all", wantMut: true, wantHosts: target},
		{name: "indeterminate_dir_reassigned_get_stays_excluded", command: `DIR=a; echo 'url=https://target.lab.local/api' > $DIR/urls.txt; DIR=b; wget -i $DIR/urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "same_indeterminate_dir_post_charges", command: `echo 'url=https://target.lab.local/api' > $DIR/req.cfg; curl -X POST -K $DIR/req.cfg`, wantMut: true, wantHosts: target},
		{name: "variable_config_appended_second_value_post", command: `CFG='url=https://first.lab.local/api'; echo "$CFG" > req.cfg; CFG='url=https://target.lab.local/api'; echo "$CFG" >> req.cfg; CFG=''; curl -X POST -K req.cfg`, wantMut: true, wantHosts: []string{"first.lab.local", "target.lab.local"}},
		{name: "variable_config_conditional_appended_second_value_post", command: `CFG='url=https://first.lab.local/api'; false && echo "$CFG" > req.cfg; CFG='url=https://target.lab.local/api'; false && echo "$CFG" >> req.cfg; CFG=''; curl -X POST -K req.cfg`, wantMut: true, wantHosts: []string{"first.lab.local", "target.lab.local"}},
		{name: "conditional_print_get_stays_excluded", command: `false && printf 'url=https://target.lab.local/api\n' > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "conditional_print_post_charges", command: `false && printf 'url=https://target.lab.local/api\n' > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "conditional_print_keeps_certain_get", command: `echo https://target.lab.local/api > urls.txt; false && echo https://other.lab.local/api > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "conditional_stdin_copy_variable_get_stays_excluded", command: `URL=https://target.lab.local/api; false && cat <<< "$URL" > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "conditional_nested_stdin_copy_external_get_stays_excluded", command: `URL=https://target.lab.local/api; sh -c 'false && cat > urls.txt' <<< "$URL"; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "conditional_nested_stdin_copy_external_post_charges", command: `URL=https://target.lab.local/api; sh -c 'false && cat > req.cfg' <<< "$URL"; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "nested_ssh_httpie_body_item_mutates", command: `ssh jump1.lab.local ssh jump2.lab.local ssh jump3.lab.local ssh jump4.lab.local https target.lab.local/api name=x`, wantMut: true, wantHosts: target},
		{name: "nested_ssh_printed_httpie_stays_read", command: `ssh jump1.lab.local ssh jump2.lab.local ssh jump3.lab.local ssh jump4.lab.local echo https target.lab.local/api name=x`, wantMut: false, wantHosts: noHosts},
		{name: "nested_ssh_no_command_stays_read", command: `ssh jump1.lab.local ssh jump2.lab.local ssh jump3.lab.local ssh jump4.lab.local ssh jump5.lab.local`, wantMut: false, wantHosts: noHosts},
		{name: "nested_ssh_httpie_offline_stays_read", command: `ssh jump1.lab.local ssh jump2.lab.local ssh jump3.lab.local ssh jump4.lab.local https --offline target.lab.local/api name=x`, wantMut: false, wantHosts: noHosts},
		{name: "printed_raw_request_nc_post", command: `printf 'POST http://target.lab.local/api HTTP/1.1\r\nHost: target.lab.local\r\nContent-Length: 0\r\n\r\n' | nc 127.0.0.1 8080`, wantMut: true, wantHosts: []string{"target.lab.local", "127.0.0.1"}},
		{name: "printed_raw_request_socat_post", command: `printf 'POST http://target.lab.local/api HTTP/1.1\r\nHost: target.lab.local\r\nContent-Length: 0\r\n\r\n' | socat - TCP:127.0.0.1:8080`, wantMut: true, wantHosts: []string{"target.lab.local", "127.0.0.1"}},
		{name: "printed_raw_request_openssl_post", command: `printf 'POST http://target.lab.local/api HTTP/1.1\r\nHost: target.lab.local\r\nContent-Length: 0\r\n\r\n' | openssl s_client -connect 127.0.0.1:443`, wantMut: true, wantHosts: []string{"target.lab.local", "127.0.0.1"}},
		{name: "printed_raw_request_standalone_host_stays_excluded", command: `printf 'POST http://target.lab.local/api HTTP/1.1\r\nHost: target.lab.local\r\n\r\n'`, wantMut: true, wantHosts: noHosts},
		{name: "pipeline_print_cat_config_post", command: `printf 'url=https://target.lab.local/api\n' | cat > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "pipeline_print_cat_urls_get", command: `printf 'https://target.lab.local/api\n' | cat > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: target},
		{name: "pipeline_print_cat_cat_config_post", command: `printf 'url=https://target.lab.local/api\n' | cat | cat > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "pipeline_cat_file_cat_config_post", command: `printf 'url=https://target.lab.local/api\n' > input.cfg; cat input.cfg | cat > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "pipeline_print_redirected_file_downstream_stays_excluded", command: `printf 'url=https://target.lab.local/api\n' > input.cfg | cat > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "tee_operand_config_post", command: `printf 'url=https://target.lab.local/api\n' | tee req.cfg /dev/null; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "tee_stdin_file_operand_config_post", command: `printf 'url=https://target.lab.local/api\n' > input.cfg; tee req.cfg < input.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "tee_append_operand_config_post", command: `echo 'url=https://first.lab.local/api' > req.cfg; printf 'url=https://target.lab.local/api\n' | tee -a req.cfg > /dev/null; curl -X POST -K req.cfg`, wantMut: true, wantHosts: []string{"first.lab.local", "target.lab.local"}},
		{name: "tee_operand_urls_get", command: `printf 'https://target.lab.local/api\n' | tee urls.txt > /dev/null; wget -i urls.txt`, wantMut: false, wantHosts: target},
		{name: "tee_downstream_cat_config_post", command: `printf 'url=https://target.lab.local/api\n' | tee input.cfg | cat > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "stdout_dup_fd3_config_post", command: `echo 'url=https://target.lab.local/api' 3>req.cfg 1>&3; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "stdout_dup_fd3_append_config_post", command: `echo 'url=https://first.lab.local/api' > req.cfg; echo 'url=https://target.lab.local/api' 3>>req.cfg 1>&3; curl -X POST -K req.cfg`, wantMut: true, wantHosts: []string{"first.lab.local", "target.lab.local"}},
		{name: "stdout_dup_then_redirect_other_stays_excluded", command: `echo 'url=https://target.lab.local/api' 3>req.cfg 1>&3 >other.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "stdout_dup_then_redirect_other_post", command: `echo 'url=https://target.lab.local/api' 3>req.cfg 1>&3 >other.cfg; curl -X POST -K other.cfg`, wantMut: true, wantHosts: target},
		{name: "cat_stdout_dup_fd3_config_post", command: `printf 'url=https://target.lab.local/api\n' > input.cfg; cat < input.cfg 3>req.cfg 1>&3; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "find_exec_gdb_config_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; find . -exec gdb --args curl -X POST -K req.cfg \;`, wantMut: true, wantHosts: target},
		{name: "parallel_gdb_config_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; parallel gdb --args curl -X POST -K req.cfg ::: x`, wantMut: true, wantHosts: target},
		{name: "find_exec_make_config_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; find . -exec make --eval='x: ; curl -X POST -K req.cfg' x \;`, wantMut: true, wantHosts: target},
		{name: "pipeline_prefix_assignment_print_cat_config_post", command: `CFG='url=https://target.lab.local/api' printf '%s' "$CFG" | cat > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: noHosts},
		{name: "pipeline_print_variable_cat_config_post", command: `CFG='url=https://target.lab.local/api'; printf '%s' "$CFG" | cat > req.cfg; CFG=''; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "make_command_line_bang_shell_expansion_producer_post", command: `make 'X!=$(shell echo url=https://target.lab.local/api > req.cfg) curl -X POST -K req.cfg' all`, wantMut: true, wantHosts: target},
		// Fifth review round: conditional replacement demotes prior
		// contents, descriptor moves, tee literal dash and option
		// validity, self-copy truncation, prefix assignments, copied
		// pipeline consumption, and make recipe and escaped-dollar
		// ordering.
		{name: "conditional_append_keeps_certain_get", command: `echo https://target.lab.local/api > urls.txt; false && echo https://other.lab.local/api >> urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: target},
		{name: "conditional_replacement_post_charges_both", command: `echo 'url=https://first.lab.local/api' > req.cfg; false && echo 'url=https://target.lab.local/api' > req.cfg; curl -X POST -K req.cfg`, wantMut: true, wantHosts: []string{"first.lab.local", "target.lab.local"}},
		{name: "stdout_move_fd3_config_post", command: `echo 'url=https://target.lab.local/api' 3>req.cfg 1>&3-; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "tee_literal_dash_config_post", command: `printf 'url=https://target.lab.local/api\n' | tee -- - >/dev/null; curl -X POST -K ./-`, wantMut: true, wantHosts: target},
		{name: "tee_literal_dash_get_stays_excluded", command: `printf 'https://target.lab.local/api\n' | tee - >/dev/null; wget -i ./-`, wantMut: false, wantHosts: noHosts},
		{name: "tee_invalid_option_urls_get_stays_excluded", command: `printf 'https://target.lab.local/api\n' | tee --bogus > urls.txt; wget -i urls.txt; true`, wantMut: false, wantHosts: noHosts},
		{name: "cat_self_truncate_urls_get_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt > urls.txt; wget -i urls.txt; true`, wantMut: false, wantHosts: noHosts},
		{name: "cat_distinct_copy_urls_get", command: `echo https://target.lab.local/api > input.txt; cat input.txt > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: target},
		{name: "prefix_assignment_print_file_get_stays_excluded", command: `CFG=https://target.lab.local/api printf '%s' "$CFG" > urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_xargs_curl_post", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | xargs curl -X POST`, wantMut: true, wantHosts: target},
		{name: "cat_file_nc_post", command: `echo 'url=https://target.lab.local/api' > req.cfg; cat req.cfg | nc 127.0.0.1 8080`, wantMut: true, wantHosts: []string{"target.lab.local", "127.0.0.1"}},
		{name: "make_eval_recipe_before_later_fragment_assignment_post", command: `make --eval='all: ; curl -X POST -K req.cfg' --eval='X!=echo url=https://target.lab.local/api > req.cfg' all`, wantMut: true, wantHosts: target},
		{name: "make_eval_escaped_dollar_assignment_post", command: "make --eval='TEXT=$$(foo\nX!=curl -X POST https://target.lab.local/api\nall:;' all", wantMut: true, wantHosts: target},
		{name: "make_eval_escaped_dollar_then_shell_post", command: `make --eval='TEXT=$$$(shell curl -X POST https://target.lab.local/api)' all`, wantMut: true, wantHosts: target},
		// Sixth review round: a reopened descriptor replaces its
		// tracked destination before duplication copies it, tee
		// validates its --output-error MODE, and copied pipeline
		// contents charge only a consumer that actually reads
		// stdin as request arguments or request text.
		{name: "stdout_reopen_readwrite_other_urls_get_stays_excluded", command: `echo https://target.lab.local/api 3>urls.txt 3<>other.txt 0<&3 1>&0; wget -i urls.txt; true`, wantMut: false, wantHosts: noHosts},
		{name: "stdout_reopen_readwrite_other_get", command: `echo https://target.lab.local/api 3>urls.txt 3<>other.txt 0<&3 1>&0; wget -i other.txt`, wantMut: false, wantHosts: target},
		{name: "stdout_reopen_readonly_other_urls_get_stays_excluded", command: `echo https://target.lab.local/api 3>urls.txt 3<other.txt 0<&3 1>&0; wget -i urls.txt; true`, wantMut: false, wantHosts: noHosts},
		{name: "stdout_readwrite_direct_urls_get", command: `echo https://target.lab.local/api 1<>urls.txt; wget -i urls.txt`, wantMut: false, wantHosts: target},
		{name: "tee_output_error_invalid_mode_urls_get_stays_excluded", command: `printf 'https://target.lab.local/api\n' | tee --output-error=bogus urls.txt >/dev/null; wget -i urls.txt; true`, wantMut: false, wantHosts: noHosts},
		{name: "tee_output_error_abbreviated_ambiguous_mode_urls_get_stays_excluded", command: `printf 'https://target.lab.local/api\n' | tee --out=w urls.txt >/dev/null; wget -i urls.txt; true`, wantMut: false, wantHosts: noHosts},
		{name: "tee_output_error_empty_mode_urls_get_stays_excluded", command: `printf 'https://target.lab.local/api\n' | tee --output-error= urls.txt >/dev/null; wget -i urls.txt; true`, wantMut: false, wantHosts: noHosts},
		{name: "tee_output_error_unambiguous_prefix_config_post", command: `printf 'url=https://target.lab.local/api\n' | tee --output-error=exit-n req.cfg >/dev/null; curl -X POST -K req.cfg`, wantMut: true, wantHosts: target},
		{name: "tee_output_error_bare_urls_get", command: `printf 'https://target.lab.local/api\n' | tee --output-error urls.txt >/dev/null; wget -i urls.txt`, wantMut: false, wantHosts: target},
		{name: "cat_file_pipe_shell_true_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | sh -c 'true'`, wantMut: false, wantHosts: noHosts},
		{name: "echo_pipe_shell_true_stays_excluded", command: `echo https://target.lab.local/api | sh -c 'true'`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_shell_cat_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | sh -c 'cat'`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_nested_shell_true_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | sh -c "sh -c 'true'"`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_shell_xargs_curl_get", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | sh -c 'xargs curl -s'`, wantMut: false, wantHosts: target},
		{name: "cat_file_pipe_shell_xargs_curl_post", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | sh -c 'xargs curl -X POST'`, wantMut: true, wantHosts: target},
		{name: "cat_file_pipe_shell_stdin_script_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | sh`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_shell_script_file_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | sh script.sh`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_python_dash_c_pass_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | python3 -c 'pass'`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_python_dash_stdin_script_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | python3 -`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_python_no_args_stdin_script_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | python3`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_python_dash_c_stdin_read_get", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | python3 -c 'import sys,urllib.request; urllib.request.urlopen(sys.stdin.read().strip())'`, wantMut: false, wantHosts: target},
		{name: "cat_file_pipe_python_script_file_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | python3 script.py`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_xargs_echo_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | xargs echo`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_curl_other_host_only", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | curl -s https://other.lab.local/api`, wantMut: false, wantHosts: []string{"other.lab.local"}},
		{name: "cat_urls_pipe_wget_stdin_input_get", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | wget -i -`, wantMut: false, wantHosts: target},
		{name: "cat_file_pipe_ssh_true_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | ssh jump.lab.local 'true'`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_ssh_xargs_curl_get", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | ssh jump.lab.local 'xargs curl -s'`, wantMut: false, wantHosts: target},
		{name: "cat_file_pipe_xargs_httpie_offline_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | xargs http --offline`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_adb_shell_true_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | adb shell true`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_adb_shell_xargs_curl_get", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | adb shell xargs curl -s`, wantMut: false, wantHosts: target},
		{name: "cat_file_pipe_find_exec_xargs_curl_post", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | find . -exec xargs curl -X POST \;`, wantMut: true, wantHosts: target},
		{name: "cat_file_pipe_parallel_curl_post", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | parallel curl -X POST`, wantMut: true, wantHosts: target},
		{name: "cat_file_pipe_parallel_input_source_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | parallel echo ::: x`, wantMut: false, wantHosts: noHosts},
		{name: "xargs_curl_redirected_urls_get", command: `echo https://target.lab.local/api > urls.txt; xargs curl -s < urls.txt`, wantMut: false, wantHosts: target},
		{name: "shell_xargs_curl_redirected_urls_post", command: `echo https://target.lab.local/api > urls.txt; sh -c 'xargs curl -X POST' < urls.txt`, wantMut: true, wantHosts: target},
		{name: "cat_file_pipe_xargs_shell_positional_post", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | xargs sh -c 'curl -X POST "$@"' sh`, wantMut: true, wantHosts: target},
		{name: "cat_file_pipe_xargs_shell_true_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | xargs sh -c 'true' sh`, wantMut: false, wantHosts: noHosts},
		{name: "cat_file_pipe_xargs_python_argv_get", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | xargs python3 -c 'import sys,urllib.request; urllib.request.urlopen(sys.argv[1])'`, wantMut: false, wantHosts: target},
		{name: "cat_file_pipe_xargs_python_pass_stays_excluded", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | xargs python3 -c 'pass'`, wantMut: false, wantHosts: noHosts},
		// Seventh review round: script source and stdin reads
		// without a request credit no baseline, descriptor
		// restoration, xargs option arity and replacement,
		// descriptor-zero interpreter reads, trailing expanding
		// arguments, xargs into converted command text, stdin
		// device paths as request inputs, and shell stdin data
		// flow into a request.
		{name: "echo_bare_url_pipe_shell_stays_excluded", command: `echo https://target.lab.local/api | sh`, wantMut: false, wantHosts: noHosts},
		{name: "printf_print_only_python_stays_excluded", command: `printf 'print("https://target.lab.local/api")\n' | python3`, wantMut: false, wantHosts: noHosts},
		{name: "printf_curl_post_pipe_shell_post", command: `printf 'curl -X POST https://target.lab.local/api\n' | sh`, wantMut: true, wantHosts: target},
		{name: "printf_curl_get_pipe_shell_get", command: `printf 'curl -s https://target.lab.local/api\n' | sh`, wantMut: false, wantHosts: target},
		{name: "comment_script_redirect_shell_stays_excluded", command: `echo '# https://target.lab.local/api' > script; sh < script`, wantMut: false, wantHosts: noHosts},
		{name: "python_dash_c_print_stdin_stays_excluded", command: `echo https://target.lab.local/api | python3 -c 'import sys; print(sys.stdin.read())'`, wantMut: false, wantHosts: noHosts},
		{name: "xargs_curl_fd3_stdin_restored_post", command: `echo https://target.lab.local/api | xargs curl -X POST 3<&0 </dev/null <&3`, wantMut: true, wantHosts: target},
		{name: "xargs_curl_stdin_replaced_stays_excluded", command: `echo https://target.lab.local/api | xargs curl -X POST https://other.lab.local/api </dev/null; true`, wantMut: true, wantHosts: []string{"other.lab.local"}},
		{name: "xargs_dash_I_arg_replacement_post", command: `echo https://target.lab.local/api | xargs -Iarg curl -X POST arg`, wantMut: true, wantHosts: target},
		{name: "python_open_fd0_urlopen_post", command: `echo https://target.lab.local/api | python3 -c 'import urllib.request; urllib.request.urlopen(urllib.request.Request(open(0).read().strip(), data=b"x"))'`, wantMut: true, wantHosts: target},
		{name: "python_dash_c_stdin_trailing_expanding_arg_post", command: `echo https://target.lab.local/api | python3 -c 'import sys,urllib.request; urllib.request.urlopen(sys.stdin.read().strip(), data=b"x")' "$HOME"`, wantMut: true, wantHosts: target},
		{name: "xargs_replace_into_shell_payload_post", command: `echo https://target.lab.local/api | xargs -I{} sh -c 'curl -X POST {}'`, wantMut: true, wantHosts: target},
		{name: "xargs_replace_into_shell_echo_stays_excluded", command: `echo https://target.lab.local/api | xargs -I{} sh -c 'echo {}'`, wantMut: false, wantHosts: noHosts},
		{name: "xargs_replace_into_python_code_post", command: `echo https://target.lab.local/api | xargs -I{} python3 -c 'import urllib.request; urllib.request.urlopen("{}", data=b"x")'`, wantMut: true, wantHosts: target},
		{name: "xargs_ssh_curl_post", command: `echo https://target.lab.local/api | xargs ssh jump curl -X POST`, wantMut: true, wantHosts: target},
		{name: "xargs_ssh_curl_get", command: `echo https://target.lab.local/api | xargs ssh jump curl -s`, wantMut: false, wantHosts: target},
		{name: "xargs_ssh_true_stays_excluded", command: `echo https://target.lab.local/api | xargs ssh jump true`, wantMut: false, wantHosts: noHosts},
		{name: "xargs_gdb_curl_post", command: `echo https://target.lab.local/api | xargs gdb --args curl -X POST`, wantMut: true, wantHosts: target},
		{name: "curl_config_dev_stdin_post", command: `echo 'url=https://target.lab.local/api' | curl -X POST -K /dev/stdin`, wantMut: true, wantHosts: target},
		{name: "curl_config_dev_fd0_post", command: `echo 'url=https://target.lab.local/api' | curl -X POST -K /dev/fd/0`, wantMut: true, wantHosts: target},
		{name: "curl_config_proc_self_fd0_post", command: `echo 'url=https://target.lab.local/api' | curl -X POST -K /proc/self/fd/0`, wantMut: true, wantHosts: target},
		{name: "shell_read_var_curl_post", command: `echo https://target.lab.local/api | sh -c 'read u; curl -X POST "$u"'`, wantMut: true, wantHosts: target},
		{name: "shell_read_var_echo_stays_excluded", command: `echo https://target.lab.local/api | sh -c 'read u; echo "$u"'`, wantMut: false, wantHosts: noHosts},
		{name: "curl_command_subst_cat_post", command: `echo https://target.lab.local/api | curl -X POST "$(cat)"`, wantMut: true, wantHosts: target},
		{name: "shell_while_read_curl_post", command: `echo https://target.lab.local/api | sh -c 'while read u; do curl -X POST "$u"; done'`, wantMut: true, wantHosts: target},
		{name: "while_read_curl_post", command: `echo https://target.lab.local/api | while read u; do curl -X POST "$u"; done`, wantMut: true, wantHosts: target},
		{name: "cat_file_while_read_curl_post", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | while read u; do curl -X POST "$u"; done`, wantMut: true, wantHosts: target},
		{name: "cat_file_brace_xargs_curl_post", command: `echo https://target.lab.local/api > urls.txt; cat urls.txt | { xargs curl -X POST; }`, wantMut: true, wantHosts: target},
		{name: "curl_script_file_redirect_shell_post", command: `echo 'curl -X POST https://target.lab.local/api' > script; sh < script`, wantMut: true, wantHosts: target},
		{name: "cat_curl_script_pipe_shell_post", command: `echo 'curl -X POST https://target.lab.local/api' > script; cat script | sh`, wantMut: true, wantHosts: target},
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

// TestCommandTextReadingsMakeTruncation pins truncation propagation from
// make extraction: with readings, where the discarded 33rd body may mutate,
// and without any reading, where 33 nested openers exhaust the budget
// before a body closes. Either way unwrapping reports incomplete, so the
// caller assumes a mutation instead of classifying read-only.
func TestCommandTextReadingsMakeTruncation(t *testing.T) {
	sequential := "--eval=x:=" + strings.Repeat("$(shell curl -s https://target.lab.local/api)", 32) +
		"$(shell curl -X POST https://target.lab.local/api)"
	nested := "--eval=x:=" + strings.Repeat("$(shell ", 33)
	for _, tc := range []struct {
		name         string
		arg          string
		wantReadings int
	}{
		{name: "sequential_bodies", arg: sequential, wantReadings: 32},
		{name: "nested_openers", arg: nested, wantReadings: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rest := []callWord{{Value: tc.arg, Literal: true}}
			readings, truncated, _ := commandTextReadings("make", rest)
			if !truncated {
				t.Fatalf("commandTextReadings(make, %q): truncated = false, want true", tc.arg)
			}
			if len(readings) != tc.wantReadings {
				t.Fatalf("commandTextReadings(make, %q): %d readings, want %d", tc.arg, len(readings), tc.wantReadings)
			}
			if _, incomplete := unwrapReadings(append([]callWord{{Value: "make", Literal: true}}, rest...)); !incomplete {
				t.Fatalf("unwrapReadings(make %q): incomplete = false, want true", tc.arg)
			}
		})
	}
}

// TestScriptLiteralConvertedCommandTextMutates pins the script-literal
// fallback: a literal that does not parse as shell still converts an ssh
// command text, and its POST counts.
func TestScriptLiteralConvertedCommandTextMutates(t *testing.T) {
	payloads := []string{
		`import subprocess; subprocess.run("ssh jump.lab.local \"sh -c 'curl -X POST https://target.lab.local/api'\" (", shell=True)`,
		`import subprocess; subprocess.run(["ssh", "jump.lab.local", "curl -X POST https://target.lab.local/api"])`,
	}
	for _, payload := range payloads {
		if !scriptPayloadMatchesMutatingHTTP("python3", payload, 0, newRunnerExpansionBudget()) {
			t.Fatalf("scriptPayloadMatchesMutatingHTTP(python3, %q) = false, want true", payload)
		}
	}
}

// TestClassifyShellCommandLongPipelineStaysFast pins the pipeline consumer
// scan to one pass over the stages: repeating the suffix search for every
// nested pipeline prefix made a few hundred cat stages take seconds, which
// stalls the guard on a command that prints nothing at all. The bound is
// far above the linear scan and far below the cubic one.
func TestClassifyShellCommandLongPipelineStaysFast(t *testing.T) {
	cmd := "echo hi" + strings.Repeat(" | cat", 512)
	start := time.Now()
	hosts, mutating, _, ok, _, _, _ := classifyShellCommand(cmd, 0)
	if !ok || mutating || len(hosts) != 0 {
		t.Fatalf("classifyShellCommand(long pipeline) = hosts %v, mutating %v, ok %v; want no hosts, read-only, ok", hosts, mutating, ok)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("classifyShellCommand(long pipeline) took %v, want under 5s", elapsed)
	}
	// The printed host still reaches a consumer at the end of a long
	// pipeline.
	cmd = "echo https://target.lab.local/api" + strings.Repeat(" | cat", 64) + " | xargs curl -X POST"
	hosts, mutating, _, ok, _, _, _ = classifyShellCommand(cmd, 0)
	if !ok || !mutating || len(hosts) != 1 || hosts[0] != "target.lab.local" {
		t.Fatalf("classifyShellCommand(long pipeline to curl) = hosts %v, mutating %v, ok %v; want [target.lab.local], mutating, ok", hosts, mutating, ok)
	}
}

// TestClassifyShellCommandRepeatedAssignmentRefsStaysFast pins assignment
// dependency resolution to memoized work: each assignment below references
// the previous one twice, so resolving every reference from scratch doubles
// the work per assignment and a 407 byte command took seconds. The bound is
// far above the memoized scan and far below the exponential one.
func TestClassifyShellCommandRepeatedAssignmentRefsStaysFast(t *testing.T) {
	var b strings.Builder
	b.WriteString("V0=x\n")
	for i := 1; i <= 16; i++ {
		fmt.Fprintf(&b, "V%d=${V%d:+x}${V%d:+x}\n", i, i-1, i-1)
	}
	b.WriteString("echo \"$V16\" > req.cfg\ncurl -X POST -K req.cfg\n")
	start := time.Now()
	_, mutating, _, ok, _, _, _ := classifyShellCommand(b.String(), 0)
	if !ok || !mutating {
		t.Fatalf("classifyShellCommand(repeated refs) = mutating %v, ok %v; want mutating, ok", mutating, ok)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("classifyShellCommand(repeated refs) took %v, want under 250ms", elapsed)
	}
}
