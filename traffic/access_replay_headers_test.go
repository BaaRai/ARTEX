package traffic

import "testing"

func TestAccessReplayRefusalChecksAllHostAndMethodOverrideHeaders(t *testing.T) {
	dupHost := AccessExchange{
		Method: "GET",
		URL:    "https://app.example/items",
		Headers: []HARHeader{
			{Name: "Host", Value: "app.example"},
			{Name: "Host", Value: "other.example"},
		},
	}
	if got, _ := AccessReplayRefusal(dupHost, nil); got != "other_host_header" {
		t.Fatalf("dup Host got %q, want other_host_header", got)
	}

	dupOverride := AccessExchange{
		Method: "POST",
		URL:    "https://app.example/items",
		Headers: []HARHeader{
			{Name: "X-HTTP-Method-Override", Value: ""},
			{Name: "X-HTTP-Method-Override", Value: "DELETE"},
		},
	}
	if got, _ := AccessReplayRefusal(dupOverride, nil); got != "method_override" {
		t.Fatalf("dup X-HTTP-Method-Override got %q, want method_override", got)
	}
}
