package intercept

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// TestClassifyHTTPActionPrintedFileReviewCases pins the printed-file
// and stdin classification edges a review round found: whitespace
// in a decoded filename is part of the name, a here-string feeds
// its decoded contents, >&0 duplicates descriptor 1 from stdin
// instead of opening a file, a converted shell inferior classifies
// its script stdin, head and tail option values are not filenames,
// a nested payload must use a read-bound value in a request before
// it confirms consumption, a compound charges possible contents
// when a child request mutates, and printed stdout is classified
// as constructed, not as joined print arguments.
func TestClassifyHTTPActionPrintedFileReviewCases(t *testing.T) {
	target := []string{"target.lab.local"}
	noHosts := []string{}
	cases := []struct {
		name      string
		command   string
		wantMut   bool
		wantHosts []string
	}{
		// Whitespace in a decoded filename.
		{name: "trailing_space_filename_survives_truncation", command: "echo 'url=https://target.lab.local/api' > 'req.cfg '\n: > req.cfg\ncurl -X POST -K 'req.cfg '", wantMut: true, wantHosts: target},
		{name: "trailing_space_filename_truncated_itself", command: "echo 'url=https://target.lab.local/api' > 'req.cfg '\n: > 'req.cfg '\ncurl -X POST -K 'req.cfg '", wantMut: true, wantHosts: noHosts},
		{name: "leading_space_filename_distinct", command: "echo 'url=https://target.lab.local/api' > ' req.cfg'\n: > req.cfg\ncurl -X POST -K ' req.cfg'", wantMut: true, wantHosts: target},

		// Here-string contents decode before classification.
		{name: "herestring_script_get", command: `sh <<<'curl -s https://target.lab.local/api'`, wantMut: false, wantHosts: target},
		{name: "herestring_script_post", command: `sh <<<'curl -X POST https://target.lab.local/api'`, wantMut: true, wantHosts: target},
		{name: "herestring_print_only", command: `sh <<<'echo https://target.lab.local/api'`, wantMut: false, wantHosts: noHosts},
		{name: "heredoc_script_get", command: "sh <<'EOF'\ncurl -s https://target.lab.local/api\nEOF", wantMut: false, wantHosts: target},

		// Numeric duplication before the file-redirect case.
		{name: "implicit_dup_saves_pipe", command: `echo https://target.lab.local/api | xargs curl -X POST >&0 </dev/null <&1`, wantMut: true, wantHosts: target},
		{name: "explicit_dup_saves_pipe", command: `echo https://target.lab.local/api | xargs curl -X POST 1>&0 </dev/null <&1`, wantMut: true, wantHosts: target},
		{name: "move_saves_pipe", command: `echo https://target.lab.local/api | xargs curl -X POST >&0- </dev/null <&1`, wantMut: true, wantHosts: target},
		{name: "dup_to_file_replaces_stdout", command: `echo https://target.lab.local/api | xargs curl -X POST >&out.txt </dev/null <&1`, wantMut: true, wantHosts: noHosts},

		// Converted shell and interpreter inferiors read script stdin.
		{name: "gdb_shell_inferior_script_get", command: "echo 'curl -s https://target.lab.local/api' > script\ngdb -batch -ex run --args sh < script", wantMut: false, wantHosts: target},
		{name: "gdb_shell_inferior_script_post", command: "echo 'curl -X POST https://target.lab.local/api' > script\ngdb -batch -ex run --args sh < script", wantMut: true, wantHosts: target},
		{name: "gdb_shell_inferior_print_only", command: "echo 'echo https://target.lab.local/api' > script\ngdb -batch -ex run --args sh < script", wantMut: false, wantHosts: noHosts},
		{name: "direct_shell_script_get", command: "echo 'curl -s https://target.lab.local/api' > script\nsh < script", wantMut: false, wantHosts: target},

		// Option operands are consumed before counting filenames.
		{name: "head_separate_count_reads_stdin", command: `echo https://target.lab.local/api | curl -X POST "$(head -n 1)"`, wantMut: true, wantHosts: target},
		{name: "head_attached_count_reads_stdin", command: `echo https://target.lab.local/api | curl -X POST "$(head -n1)"`, wantMut: true, wantHosts: target},
		{name: "head_long_count_reads_stdin", command: `echo https://target.lab.local/api | curl -X POST "$(head --lines 1)"`, wantMut: true, wantHosts: target},
		{name: "tail_separate_count_reads_stdin", command: `echo https://target.lab.local/api | curl -X POST "$(tail -n 1)"`, wantMut: true, wantHosts: target},
		{name: "head_named_file_not_stdin", command: `echo https://target.lab.local/api | curl -X POST "$(head -n 1 urls.txt)"`, wantMut: true, wantHosts: noHosts},
		{name: "head_dashdash_named_file", command: `echo https://target.lab.local/api | curl -X POST "$(head -- -n)"`, wantMut: true, wantHosts: noHosts},
		// The obsolete +N count is tail only: for head it is a
		// filename, so head +2 never reads the piped URL.
		{name: "head_plus_count_named_file", command: `echo https://target.lab.local/api | curl "$(head +2)"; true`, wantMut: false, wantHosts: noHosts},
		{name: "tail_plus_count_reads_stdin", command: `echo https://target.lab.local/api | curl -X POST "$(tail +2)"`, wantMut: true, wantHosts: target},

		// A bound value must reach a request inside a nested payload.
		{name: "nested_shell_print_only_no_credit", command: `echo https://target.lab.local/api | sh -c 'read u; sh -c '\''echo "$1"'\'' sh "$u"'`, wantMut: false, wantHosts: noHosts},
		{name: "nested_shell_curl_credits", command: `echo https://target.lab.local/api | sh -c 'read u; sh -c '\''curl -s "$1"'\'' sh "$u"'`, wantMut: false, wantHosts: target},
		{name: "nested_shell_post_charges", command: `echo https://target.lab.local/api | sh -c 'read u; sh -c '\''curl -X POST "$1"'\'' sh "$u"'`, wantMut: true, wantHosts: target},
		{name: "nested_interpreter_print_only_no_credit", command: `echo https://target.lab.local/api | sh -c 'read u; python3 -c '\''import sys; print(sys.argv[1])'\'' "$u"'`, wantMut: false, wantHosts: noHosts},
		{name: "nested_interpreter_request_credits", command: `echo https://target.lab.local/api | sh -c 'read u; python3 -c '\''import sys,urllib.request; urllib.request.urlopen(sys.argv[1])'\'' "$u"'`, wantMut: false, wantHosts: target},
		{name: "env_supplied_shell_curl_credits", command: `echo https://target.lab.local/api | sh -c 'read u; U="$u" sh -c '\''curl -s "$U"'\'''`, wantMut: false, wantHosts: target},
		{name: "env_supplied_shell_echo_no_credit", command: `echo https://target.lab.local/api | sh -c 'read u; U="$u" sh -c '\''echo "$U"'\'''`, wantMut: false, wantHosts: noHosts},

		// Compound mutation comes from child requests.
		{name: "conditional_producer_while_post", command: "true && echo https://target.lab.local/api > urls.txt\ncat urls.txt | while read u; do curl -X POST \"$u\"; done", wantMut: true, wantHosts: target},
		{name: "conditional_producer_brace_xargs_post", command: "true && echo https://target.lab.local/api > urls.txt\ncat urls.txt | { xargs curl -X POST; }", wantMut: true, wantHosts: target},
		{name: "conditional_producer_while_get_no_possible_credit", command: "true && echo https://target.lab.local/api > urls.txt\ncat urls.txt | while read u; do curl -s \"$u\"; done", wantMut: false, wantHosts: noHosts},
		{name: "certain_producer_while_get_credits", command: "echo https://target.lab.local/api > urls.txt\ncat urls.txt | while read u; do curl -s \"$u\"; done", wantMut: false, wantHosts: target},

		// Printed stdout, not joined print arguments.
		{name: "printf_format_pipe_shell_get", command: `printf '%s\n' 'curl -s https://target.lab.local/api' | sh`, wantMut: false, wantHosts: target},
		{name: "printf_format_pipe_shell_post", command: `printf '%s\n' 'curl -X POST https://target.lab.local/api' | sh`, wantMut: true, wantHosts: target},
		{name: "echo_no_newline_pipe_shell_get", command: `echo -n 'curl -s https://target.lab.local/api' | sh`, wantMut: false, wantHosts: target},
		{name: "printf_print_only_pipe_shell", command: `printf '%s\n' 'echo https://target.lab.local/api' | sh`, wantMut: false, wantHosts: noHosts},
		{name: "printf_script_file_get", command: "printf '%s\\n' 'curl -s https://target.lab.local/api' > script\nsh < script", wantMut: false, wantHosts: target},
		{name: "echo_escapes_script_file_post", command: "echo -e 'curl -X POST https://target.lab.local/api\\n' > script\nsh < script", wantMut: true, wantHosts: target},
		// A %b \c stops the whole printf invocation, not just
		// its own argument, so the later %s never prints.
		{name: "printf_b_terminates_invocation", command: `printf '%b%s' '\c' 'curl -s https://target.lab.local/api' | sh; true`, wantMut: false, wantHosts: noHosts},
		{name: "printf_b_keeps_output_before_terminator", command: `printf '%b%s' 'curl -s https://target.lab.local/api\c' 'ignored' | sh; true`, wantMut: false, wantHosts: target},
		// %q quotes its argument as one shell word, so the
		// receiving shell runs no curl at all.
		{name: "printf_q_quoting_pipe_shell", command: `printf '%q\n' 'curl -s https://target.lab.local/api' | sh; true`, wantMut: false, wantHosts: noHosts},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mut := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mut != tc.wantMut {
				t.Fatalf("ClassifyHTTPAction(%q): mutating = %v, want %v (hosts=%v)", tc.command, mut, tc.wantMut, hosts)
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

// TestPrintedStdoutConstruction pins the stdout an echo or printf
// invocation writes: flags, format operands, reuse and escapes.
func TestPrintedStdoutConstruction(t *testing.T) {
	word := func(s string) callWord { return callWord{Value: s, Literal: true} }
	cases := []struct {
		prog string
		rest []string
		want string
	}{
		{prog: "echo", rest: []string{"a", "b"}, want: "a b\n"},
		{prog: "echo", rest: []string{"-n", "a"}, want: "a"},
		{prog: "echo", rest: []string{"-ne", `a\tb`}, want: "a\tb"},
		{prog: "echo", rest: []string{"-x", "a"}, want: "-x a\n"},
		{prog: "echo", rest: nil, want: "\n"},
		{prog: "printf", rest: []string{`%s\n`, "curl -s https://target.lab.local/api"}, want: "curl -s https://target.lab.local/api\n"},
		{prog: "printf", rest: []string{"%s %s\n", "a", "b", "c"}, want: "a b\nc \n"},
		{prog: "printf", rest: []string{"100%%\n"}, want: "100%\n"},
		{prog: "printf", rest: []string{`%b`, `a\nb`}, want: "a\nb"},
		{prog: "printf", rest: []string{"--", "-%s", "x"}, want: "-x"},
		{prog: "printf", rest: []string{"%d", "not-a-number"}, want: "0"},
		{prog: "printf", rest: []string{"%b%s", `\c`, "curl -s https://target.lab.local/api"}, want: ""},
		{prog: "printf", rest: []string{"%b%s", `a\cb`, "ignored"}, want: "a"},
		{prog: "printf", rest: []string{`%q\n`, "curl -s https://target.lab.local/api"}, want: "curl\\ -s\\ https://target.lab.local/api\n"},
		{prog: "printf", rest: []string{"%q", ""}, want: "''"},
		{prog: "printf", rest: []string{"%q", "a'b"}, want: `a\'b`},
		{prog: "printf", rest: []string{"%q", "plain-1.txt"}, want: "plain-1.txt"},
		{prog: "printf", rest: []string{"%5s", "x"}, want: "    x"},
	}
	for _, tc := range cases {
		rest := make([]callWord, len(tc.rest))
		for i, s := range tc.rest {
			rest[i] = word(s)
		}
		if got := printedStdout(tc.prog, rest, nil); got != tc.want {
			t.Errorf("printedStdout(%q, %q) = %q, want %q", tc.prog, tc.rest, got, tc.want)
		}
	}
}

// TestClassifyHTTPActionCatDoublingBounded pins the retained-text
// budget: cat f f doubling repeated through a short command must
// not allocate exponentially, the hosts in the copied contents
// still charge, and the capped classification fails closed instead
// of crediting a read-only baseline from uninspected text.
func TestClassifyHTTPActionCatDoublingBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("echo 'curl -s https://target.lab.local/api' > f0\n")
	for i := 1; i <= 18; i++ {
		fmt.Fprintf(&b, "cat f%d f%d > f%d\n", i-1, i-1, i)
	}
	b.WriteString("sh < f18\n")
	command := b.String()
	input, _ := json.Marshal(map[string]string{"command": command})

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	hosts, mut := ClassifyHTTPAction("Bash", input, command, "")
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32<<20 {
		t.Fatalf("doubling classification allocated %d bytes, want under %d", allocated, 32<<20)
	}
	if !mut {
		t.Fatalf("ClassifyHTTPAction(doubling): mutating = false, want fail-closed true (hosts=%v)", hosts)
	}
	if len(hosts) != 1 || hosts[0] != "target.lab.local" {
		t.Fatalf("ClassifyHTTPAction(doubling): hosts = %v, want [target.lab.local]", hosts)
	}

	// A small copy stays a confirmed read.
	small := "echo 'curl -s https://target.lab.local/api' > f0\ncat f0 f0 > f1\nsh < f1\n"
	smallInput, _ := json.Marshal(map[string]string{"command": small})
	hosts, mut = ClassifyHTTPAction("Bash", smallInput, small, "")
	if mut || len(hosts) != 1 || hosts[0] != "target.lab.local" {
		t.Fatalf("ClassifyHTTPAction(small copy): hosts=%v mutating=%v, want [target.lab.local] false", hosts, mut)
	}
}

// TestClassifyHTTPActionStdinScriptOverflowEmptyText pins the
// overflow fallback for a converted shell inferior: when the
// retained-text budget is exhausted before the script is printed,
// the script record keeps its hosts with empty text, and the
// fallback must still charge those hosts as a possible mutation
// instead of dropping them with the capped text.
func TestClassifyHTTPActionStdinScriptOverflowEmptyText(t *testing.T) {
	var b strings.Builder
	padding := strings.Repeat("a", 64<<10)
	for i := 0; i < 8; i++ {
		b.WriteString("echo '" + padding + "' > padding\n")
	}
	b.WriteString("echo 'curl -X POST https://target.lab.local/api' > script\n")
	b.WriteString("gdb -batch -ex run --args sh < script\n")
	command := b.String()
	input, _ := json.Marshal(map[string]string{"command": command})
	hosts, mut := ClassifyHTTPAction("Bash", input, command, "")
	if !mut {
		t.Fatalf("ClassifyHTTPAction(overflow script): mutating = false, want fail-closed true (hosts=%v)", hosts)
	}
	if len(hosts) != 1 || hosts[0] != "target.lab.local" {
		t.Fatalf("ClassifyHTTPAction(overflow script): hosts = %v, want [target.lab.local]", hosts)
	}
}

// TestPrintedStdoutWidthBounded pins the printf width bound: a
// huge field width must not allocate its full padding during
// classification, the truncation records overflow on the budget,
// and text after the padding still prints so its hosts are read.
func TestPrintedStdoutWidthBounded(t *testing.T) {
	word := func(s string) callWord { return callWord{Value: s, Literal: true} }
	budget := newRetainedTextBudget()
	out := printedStdout("printf", []callWord{word("%16777216s%s"), word("x"), word("curl -X POST https://target.lab.local/api")}, budget)
	if len(out) > maxRetainedTextBytes+len("curl -X POST https://target.lab.local/api") {
		t.Fatalf("printedStdout(huge width) constructed %d bytes, want bounded near %d", len(out), maxRetainedTextBytes)
	}
	if !budget.overflow {
		t.Fatalf("printedStdout(huge width): budget overflow = false, want true")
	}
	if !strings.HasSuffix(out, "curl -X POST https://target.lab.local/api") {
		t.Fatalf("printedStdout(huge width) = %q..., want the text after the padding preserved", out[:64])
	}
}
