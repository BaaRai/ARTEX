package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPollLoopDetector(t *testing.T) {
	t.Setenv("ARTEX_ANTIPOLL_REPEAT", "")
	cases := []struct {
		name  string
		steps []struct {
			id      string
			tool    string
			input   string
			output  string
			isError bool
			want    bool
		}
	}{
		{
			name: "three_identical_webfetch_polls_interleaved_with_sleep_triggers",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s1", tool: "Sleep", input: `{"seconds":60}`, output: "slept"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s2", tool: "Sleep", input: `{"seconds":60}`, output: "slept"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`, want: true},
			},
		},
		{
			name: "bash_curl_get_and_bash_sleep_triggers_on_third_repeat",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s1", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s2", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned", want: true},
			},
		},
		{
			name: "changing_response_body_resets_streak",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v1"},
				{id: "s1", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2"},
				{id: "s2", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2", want: false},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newPollLoopDetector()
			for _, st := range tc.steps {
				d.onToolUse(st.id, st.tool, st.input)
				got := d.onToolResult(st.id, st.output, st.isError)
				if got != st.want {
					t.Fatalf("step %s (%s): got triggered=%v, want %v", st.id, st.tool, got, st.want)
				}
			}
		})
	}
}

type pollStep struct {
	id, tool, input, output string
	isError, want           bool
}

func runPoll(t *testing.T, steps []pollStep) {
	t.Helper()
	d := newPollLoopDetector()
	for _, st := range steps {
		d.onToolUse(st.id, st.tool, st.input)
		got := d.onToolResult(st.id, st.output, st.isError)
		if got != st.want {
			t.Fatalf("step %s (%s): got triggered=%v, want %v", st.id, st.tool, got, st.want)
		}
	}
}

func extraCall(tool string, params any) string {
	b, err := json.Marshal(map[string]any{"tool_name": tool, "params": params})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestPollSignatureCanonicalizesExtraTools(t *testing.T) {
	t.Setenv("ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH", "")
	t.Setenv("ARTEX_ANTIPOLL_EXTRA_TOOLS", "")
	wrapped := classifyPollCall("ExecuteExtraTool", `{ "params" : { "url" : "https://app.example/sign-in" } , "tool_name" : "MCP__Camofox__navigate" }`)
	reordered := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__camofox__navigate","params":{"url":"https://app.example/sign-in"}}`)
	direct := classifyPollCall("mcp__camofox__navigate", `{"url":"https://app.example/sign-in"}`)
	if wrapped.reset || wrapped.sig == "" || !wrapped.requireHash {
		t.Fatalf("navigate should require a matching response, got %#v", wrapped)
	}
	if wrapped.sig != reordered.sig || wrapped.sig != direct.sig {
		t.Fatalf("signatures differ:\n wrapped %q\n reordered %q\n direct %q", wrapped.sig, reordered.sig, direct.sig)
	}
	if !strings.Contains(wrapped.sig, "mcp__camofox__navigate:") || !strings.Contains(wrapped.sig, "https://app.example/sign-in") {
		t.Fatalf("signature %q missing tool or url", wrapped.sig)
	}

	// The field names match encoding/json's case-insensitive keys, and an
	// omitted params object fingerprints the same as {}.
	altKeys := classifyPollCall("ExecuteExtraTool", `{"Tool_Name":"mcp__camofox__snapshot","Params":{}}`)
	omitted := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__camofox__snapshot"}`)
	nullParams := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__camofox__snapshot","params":null}`)
	if altKeys.sig == "" || altKeys.sig != omitted.sig || altKeys.sig != nullParams.sig {
		t.Fatalf("empty params signatures differ: %q %q %q", altKeys.sig, omitted.sig, nullParams.sig)
	}

	evalA := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__browser__evaluate_js","params":{"expression":"document.title"}}`)
	evalB := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__browser__evaluate_js","params":{"expression":"document.body.innerText"}}`)
	if evalA.sig == "" || evalA.sig == evalB.sig || !evalA.requireHash {
		t.Fatalf("evaluate_js expressions = %#v vs %#v", evalA, evalB)
	}

	click := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__browser__click","params":{"selector":"#go"}}`)
	if !click.reset || click.sig != "" {
		t.Fatalf("click = %#v, want reset", click)
	}
	// The event cannot distinguish jobs/click__status from jobs__click/status.
	for _, name := range []string{"mcp__jobs__click__status", "mcp__jobs___status"} {
		if call := classifyPollCall(name, `{}`); !call.reset {
			t.Errorf("ambiguous name %q = %#v, want reset", name, call)
		}
	}
	post := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__http__request","params":{"url":"https://x","request":{"method":"DELETE"}}}`)
	if !post.reset {
		t.Fatalf("DELETE method = %#v, want reset", post)
	}
	get := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__http__request","params":{"method":"GET","url":"https://x"}}`)
	if get.reset || get.sig == "" || !get.requireHash {
		t.Fatalf("GET request = %#v, want a hash-required read", get)
	}

	// Built-ins keep their historical signatures when wrapped.
	bash := classifyPollCall("Bash", `{"command":"curl  -s   https://a.ctf/status"}`)
	wrappedBash := classifyPollCall("ExecuteExtraTool", `{"tool_name":"Bash","params":{"command":"curl  -s   https://a.ctf/status"}}`)
	if bash.sig != "Bash:curl -s https://a.ctf/status" || bash.sig != wrappedBash.sig || !bash.requireHash {
		t.Fatalf("bash sig = %q wrapped = %q", bash.sig, wrappedBash.sig)
	}
	bashPost := classifyPollCall("ExecuteExtraTool", `{"tool_name":"Bash","params":{"command":"curl -X POST https://a.ctf"}}`)
	if !bashPost.reset {
		t.Fatalf("wrapped bash POST = %#v, want reset", bashPost)
	}
	onlySleep := classifyPollCall("ExecuteExtraTool", `{"tool_name":"Bash","params":{"command":"sleep 5"}}`)
	if !onlySleep.sleep || onlySleep.sig != "" || onlySleep.reset {
		t.Fatalf("wrapped sleep = %#v", onlySleep)
	}
	fetch := classifyPollCall("ExecuteExtraTool", `{"tool_name":"WebFetch","params":{"url":"https://a.ctf/status"}}`)
	if fetch.sig != "WebFetch:https://a.ctf/status" || !fetch.requireHash {
		t.Fatalf("wrapped WebFetch = %#v", fetch)
	}

	if !classifyPollCall("record_fact", `{"summary":"x"}`).reset {
		t.Fatal("a direct platform tool must still reset the streak")
	}
	if !classifyPollCall("SearchExtraTools", `{"query":"navigate"}`).reset {
		t.Fatal("SearchExtraTools is discovery, not a poll")
	}
	if !classifyPollCall("ExecuteExtraTool", `{"tool_name":"record_fact","params":{"summary":"x"}}`).reset {
		t.Fatal("wrapping record_fact must not turn it into a poll")
	}
	if !classifyPollCall("browser_navigate", `{"url":"https://x/sign-in"}`).reset {
		t.Fatal("a direct non-mcp name is not a poll until ARTEX_ANTIPOLL_EXTRA_TOOLS says so")
	}
}

func TestPollLoopExtraToolReads(t *testing.T) {
	t.Setenv("ARTEX_ANTIPOLL_REPEAT", "")
	t.Setenv("ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH", "")
	nav := extraCall("mcp__camofox__navigate", map[string]string{"url": "https://app.example/sign-in"})
	navOther := extraCall("mcp__camofox__navigate", map[string]string{"url": "https://app.example/home"})
	eval := extraCall("mcp__browser__evaluate_js", map[string]string{"expression": "document.title"})
	click := extraCall("mcp__browser__click", map[string]string{"selector": "#go"})
	status := extraCall("mcp__page__status", map[string]string{"job": "1"})

	t.Run("changing_browser_response_resets_streak", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "<html>t=1</html>"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "<html>t=2</html>"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 8"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: nav, output: "<html>t=3</html>"},
		})
	})

	t.Run("direct_mcp_and_wrapper_share_a_streak", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "page-a"},
			{id: "s1", tool: "Sleep", input: `{"seconds":5}`, output: "slept"},
			{id: "2", tool: "mcp__camofox__navigate", input: `{"url":"https://app.example/sign-in"}`, output: "page-a"},
			{id: "s2", tool: "mcp__camofox__sleep", input: `{"ms":5000}`, output: "slept"},
			{id: "3", tool: "MCP__Camofox__Navigate", input: `{"url":"https://app.example/sign-in"}`, output: "page-a", want: true},
		})
	})

	t.Run("server_name_does_not_make_a_read_a_write_or_wait", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_REPEAT", "2")
		for _, name := range []string{"mcp__click__status", "MCP__sleep__status"} {
			runPoll(t, []pollStep{
				{id: "1", tool: "mcp__other__status", input: `{}`, output: "ok"},
				{id: "s1", tool: "Sleep"},
				{id: "2", tool: "ExecuteExtraTool", input: extraCall(name, nil), output: "ok"},
				{id: "s2", tool: "Sleep"},
				{id: "3", tool: name, input: `{}`, output: "ok", want: true},
			})
		}
	})

	t.Run("no_sleep_does_not_trigger", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: eval, output: "Sign in"},
			{id: "2", tool: "ExecuteExtraTool", input: eval, output: "Sign in"},
			{id: "3", tool: "ExecuteExtraTool", input: eval, output: "Sign in"},
			{id: "4", tool: "ExecuteExtraTool", input: eval, output: "Sign in"},
		})
	})

	t.Run("different_url_does_not_accumulate", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: navOther, output: "a"},
			{id: "s3", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "4", tool: "ExecuteExtraTool", input: navOther, output: "a"},
			{id: "s4", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "5", tool: "ExecuteExtraTool", input: navOther, output: "a", want: true},
		})
	})

	t.Run("click_and_platform_tools_reset", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			// The third navigate would trip if the click did not reset.
			{id: "c", tool: "ExecuteExtraTool", input: click, output: "clicked"},
			{id: "3", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s3", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "4", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "r", tool: "record_fact", input: `{"summary":"still on the sign-in page"}`, output: "ok"},
			{id: "5", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s4", tool: "Sleep", input: `{"seconds":5}`, output: "slept"},
			{id: "6", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s5", tool: "SearchExtraTools", input: `{"query":"navigate"}`, output: "list"},
			{id: "7", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s6", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "8", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s7", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "9", tool: "ExecuteExtraTool", input: nav, output: "a", want: true},
		})
	})

	t.Run("errors_do_not_count_as_polls", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: eval, output: "boom", isError: true},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: eval, output: "boom", isError: true},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: eval, output: "boom", isError: true},
		})
	})

	t.Run("page_in_server_name_still_requires_identical_body", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: status, output: "queued"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: status, output: "running"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: status, output: "running"},
		})
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: status, output: "running"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: status, output: "<<<UNTRUSTED_OUTPUT aaaa>>>>\nrunning\n<<<END_UNTRUSTED_OUTPUT aaaa>>>>"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: status, output: "<<<UNTRUSTED_OUTPUT bbbb>>>>\nrunning\n<<<END_UNTRUSTED_OUTPUT bbbb>>>>", want: true},
		})
	})

	t.Run("wrapped_webfetch_still_requires_identical_body", func(t *testing.T) {
		in := extraCall("WebFetch", map[string]string{"url": "https://a.ctf/status"})
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: in, output: "v1"},
			{id: "s1", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
			{id: "2", tool: "ExecuteExtraTool", input: in, output: "v2"},
			{id: "s2", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
			{id: "3", tool: "ExecuteExtraTool", input: in, output: "v3"},
		})
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: in, output: "v"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 1"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: in, output: "v"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 1"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: in, output: "v", want: true},
		})
	})
}

func TestPollLoopExtraConfig(t *testing.T) {
	t.Setenv("ARTEX_ANTIPOLL_REPEAT", "")
	t.Setenv("ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH", "")
	nav := extraCall("mcp__camofox__navigate", map[string]string{"url": "https://app.example/sign-in"})
	status := extraCall("mcp__scan__status", map[string]string{"job": "1"})

	t.Run("require_response_hash_forces_a_body_match", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH", "1")
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "t=1"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "t=2"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: nav, output: "t=3"},
		})
	})

	t.Run("ignore_response_hash_counts_any_extra_read", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH", "off")
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: status, output: "queued"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: status, output: "running"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: status, output: "done", want: true},
		})
	})

	t.Run("configured_prefix_covers_a_direct_tool", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_EXTRA_TOOLS", "browser_*,playwright_navigate")
		in := `{"url":"https://app.example/sign-in"}`
		for _, tool := range []string{"browser_navigate", "playwright_navigate"} {
			runPoll(t, []pollStep{
				{id: "1", tool: tool, input: in, output: "t=1"},
				{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
				{id: "2", tool: tool, input: in, output: "t=1"},
				{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
				{id: "3", tool: tool, input: in, output: "t=1", want: true},
			})
		}
		// An exact name that is not a prefix does not cover a longer tool.
		if !classifyPollCall("playwright_navigate_back", in).reset {
			t.Fatal("exact ARTEX_ANTIPOLL_EXTRA_TOOLS entry must not prefix-match")
		}
	})

	t.Run("repeat_threshold", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_REPEAT", "2")
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "a", want: true},
		})
	})

	t.Run("invalid_repeat_keeps_the_default", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_REPEAT", "1")
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: nav, output: "a", want: true},
		})
		t.Setenv("ARTEX_ANTIPOLL_REPEAT", "nope")
		if pollLoopRepeatThreshold() != pollLoopDefaultRepeat {
			t.Fatalf("threshold = %d, want %d", pollLoopRepeatThreshold(), pollLoopDefaultRepeat)
		}
	})
}
