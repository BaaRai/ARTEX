package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// A proxy refusal in a Bash result must be explained to the agent as a proxy
// decision, never left looking like an outage or a target response.
func TestBashEgressRefusalDiagnostic(t *testing.T) {
	tests := []struct {
		name       string
		result     actool.Result
		wantMarker string
	}{
		{
			// curl's own CONNECT wording can be quoted by a target body: only
			// the strong proxy marker below establishes who produced it.
			name:       "curl CONNECT 403 stays conditional",
			result:     actool.Errorf("curl: (56) CONNECT tunnel failed, response 403"),
			wantMarker: "possible_egress_refusal",
		},
		{
			name:       "curl CONNECT 502 stays conditional",
			result:     actool.Errorf("curl: (56) CONNECT tunnel failed, response 502"),
			wantMarker: "possible_egress_refusal",
		},
		{
			name:       "wget proxy code stays conditional",
			result:     actool.Errorf("Received HTTP code 403 from proxy after CONNECT"),
			wantMarker: "possible_egress_refusal",
		},
		{
			name:       "target body quoting after-CONNECT text stays conditional",
			result:     actool.Errorf("HTTP/1.1 500 Internal Server Error\nbody: Received HTTP code 403 from proxy after CONNECT"),
			wantMarker: "possible_egress_refusal",
		},
		{
			name:       "proxy body without a proxy marker stays conditional",
			result:     actool.Errorf("egress denied: domain \"www.onm.nat.tn\" is not in task scope"),
			wantMarker: "possible_egress_refusal",
		},
		{
			name:   "target 403 body is not a proxy refusal",
			result: actool.Errorf("HTTP/1.1 403 Forbidden\nserver: nginx"),
		},
		{
			// A target (or a captured log) can quote our refusal wording; the
			// substring alone must not be reported as a proxy decision.
			name:       "target response quoting the refusal text",
			result:     actool.Errorf("HTTP/1.1 500 Internal Server Error\nbody: egress denied: maintenance window"),
			wantMarker: "possible_egress_refusal",
		},
		{
			name:   "ordinary failure",
			result: actool.Errorf("tool failed\n\n[exit code 1]"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := actool.Build(actool.Spec{
				Name: "Bash",
				Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
					return tt.result, nil
				},
			})
			got, err := diagnoseBashTool(base).Call(context.Background(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			text := got.Flatten()
			if tt.wantMarker == "" {
				if strings.Contains(text, "[ARTEX diagnostic:") {
					t.Fatalf("unexpected diagnostic: %s", text)
				}
				return
			}
			if !strings.Contains(text, "[ARTEX diagnostic: "+tt.wantMarker+"]") {
				t.Fatalf("missing %s diagnostic: %s", tt.wantMarker, text)
			}
			if !got.IsError {
				t.Fatalf("diagnosed result is not an error: %s", text)
			}
		})
	}
}
