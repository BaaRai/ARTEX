package llmpolicy

import "testing"

func TestIsQuotaExhaustedMessageHTTP402PrecedesTransientKeywords(t *testing.T) {
	cases := []struct {
		name string
		msg  string
		want bool
	}{
		{"HTTP 402 with RPM phrase", "provider: HTTP 402 Payment Required: upgrade plan to restore RPM quota", true},
		{"status 402 with rate limit phrase", `{"status_code":402,"message":"rate limit reached because credit balance is zero"}`, true},
		{"status 402 with quota metric phrase", "status 402: quota_metric exceeded; billing required", true},
		{"HTTP 429 with RPM phrase stays transient", "HTTP 429: quota exceeded for quota metric RPM", false},
		{"HTTP 403 with 402 text stays auth error", "HTTP 403 Forbidden: status 402 mentioned in body", false},
		{"HTTP 429 citing HTTP 402 stays transient", "HTTP 429: rate limit exceeded; see HTTP 402 billing docs", false},
		{"HTTP 429 citing HTTP 402 without rate phrase stays false", "HTTP 429: too slow, unrelated HTTP 402 doc link", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsQuotaExhaustedMessage(tc.msg); got != tc.want {
				t.Fatalf("IsQuotaExhaustedMessage(%q) = %v, want %v", tc.msg, got, tc.want)
			}
		})
	}
}
