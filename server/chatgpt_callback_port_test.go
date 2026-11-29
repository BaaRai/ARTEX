package server

import "testing"

func TestChatGPTCallbackPortConfiguration(t *testing.T) {
	for _, tc := range []struct{ port, host string }{
		{"", "127.0.0.1:8787"},
		{"8797", "127.0.0.1:8797"},
		{"0", "127.0.0.1:8787"},
		{"99999", "127.0.0.1:8787"},
		{"01", "127.0.0.1:8787"},
		{"evil.test", "127.0.0.1:8787"},
	} {
		t.Run(tc.port, func(t *testing.T) {
			t.Setenv("ARTEX_CHATGPT_CALLBACK_PORT", tc.port)
			if got := chatGPTCallbackHost(); got != tc.host {
				t.Errorf("host = %q, want %q", got, tc.host)
			}
		})
	}
}
