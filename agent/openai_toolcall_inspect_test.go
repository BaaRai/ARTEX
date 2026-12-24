package agent

import "testing"

func TestInspectOpenAIToolCallBody(t *testing.T) {
	cases := []struct {
		name           string
		raw            string
		wantAttempted  bool
		wantParseError bool
		wantParsed     int
	}{
		{
			name:          "plain_text_no_tool_call",
			raw:           `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Hello world"}}]}`,
			wantAttempted: false,
		},
		{
			name:          "openai_structured_valid",
			raw:           `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Lisbon\"}"}}]}}]}`,
			wantAttempted: true,
			wantParsed:    1,
		},
		{
			name:          "openai_structured_raw_object_repaired",
			raw:           `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"get_weather","arguments":{"city":"Lisbon"}}}]}}]}`,
			wantAttempted: true,
			wantParsed:    1,
		},
		{
			name:           "openai_structured_invalid_args_json",
			raw:            `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{not valid json"}}]}}]}`,
			wantAttempted:  true,
			wantParseError: true,
		},
		{
			name:          "qwen3_xml_inline_valid",
			raw:           `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<tool_call><function=convert_units><parameter=value>42</parameter><parameter=from_unit>km</parameter></function></tool_call>"}}]}`,
			wantAttempted: true,
			wantParsed:    1,
		},
		{
			name:           "qwen3_xml_inline_broken",
			raw:            `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<tool_call><function=><parameter=value>42</tool_call>"}}]}`,
			wantAttempted:  true,
			wantParseError: true,
		},
		{
			name:          "jinja_json_inline_valid",
			raw:           `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<tool_call>{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Porto\"}}</tool_call>"}}]}`,
			wantAttempted: true,
			wantParsed:    1,
		},
		{
			name:           "jinja_json_inline_broken",
			raw:            `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<tool_call>{broken json</tool_call>"}}]}`,
			wantAttempted:  true,
			wantParseError: true,
		},
		{
			name: "sse_stream_structured_valid",
			raw: "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_sse\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\"}}]}}]}\n\n" +
				"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"Lisbon\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
				"data: [DONE]\n\n",
			wantAttempted: true,
			wantParsed:    1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := InspectOpenAIToolCallBody([]byte(tc.raw))
			if got.Attempted != tc.wantAttempted {
				t.Fatalf("Attempted=%v want %v (got=%+v)", got.Attempted, tc.wantAttempted, got)
			}
			if got.ParseError != tc.wantParseError {
				t.Fatalf("ParseError=%v want %v (reason=%q)", got.ParseError, tc.wantParseError, got.ErrorReason)
			}
			if !tc.wantParseError && got.ParsedCount != tc.wantParsed {
				t.Fatalf("ParsedCount=%d want %d", got.ParsedCount, tc.wantParsed)
			}
		})
	}
}
