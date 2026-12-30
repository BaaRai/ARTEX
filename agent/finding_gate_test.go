package agent

import "testing"

// Synthetic cases for the severity gate: the SPA-shell 200 that used to
// become "critical admin access" must cap low, and a real PII proof with a
// baseline difference must keep its severity.
func TestFindingSeverityGate(t *testing.T) {
	cases := []struct {
		name string
		in   FindingGateInput
		want string
	}{
		{
			name: "spa shell 200 claimed as critical admin access caps low",
			in: FindingGateInput{
				Severity: "critical", ResponseClassification: "spa_shell",
				ProofType: "auth_bypass", Name: "Admin panel unauthenticated access",
				Evidence:           "GET /admin -> 200 <div id=root></div>",
				ProofQuote:         "<div id=root></div>",
				BaselineDifference: "none checked",
			},
			want: "low",
		},
		{
			name: "public admin login page caps medium",
			in: FindingGateInput{
				Severity: "high", ResponseClassification: "login_page",
				ProofType: "config_exposure", Name: "Admin login publicly accessible",
			},
			want: "medium",
		},
		{
			name: "soft 404 with 200 caps low",
			in: FindingGateInput{
				Severity: "high", ResponseClassification: "soft_error",
				ProofType: "data_exposure", Name: "Sensitive file exposed",
			},
			want: "low",
		},
		{
			name: "catch-all shell caps low",
			in: FindingGateInput{
				Severity: "critical", ResponseClassification: "catch_all",
				ProofType: "data_exposure", Name: "176 sensitive files exposed",
			},
			want: "low",
		},
		{
			name: "high with no proof declaration downgrades medium",
			in:   FindingGateInput{Severity: "high", Name: "Auth bypass", Evidence: "200 OK"},
			want: "medium",
		},
		{
			name: "real PII in JSON with quote and baseline keeps critical",
			in: FindingGateInput{
				Severity: "critical", ResponseClassification: "json_api_data",
				ProofType: "pii_data", Name: "Unauthenticated user PII exposure",
				Evidence:           `GET /api/users -> 200 {"name":"Demo User","dob":"1990-01-01","father_name":"Demo Father"}`,
				ProofQuote:         `"father_name":"Demo Father"`,
				BaselineDifference: "random path returns SPA shell; no-auth request to /api/users returns full user records, baseline login page differs",
			},
			want: "critical",
		},
		{
			name: "quote not in evidence downgrades medium",
			in: FindingGateInput{
				Severity: "high", ResponseClassification: "json_api_data",
				ProofType: "pii_data", Evidence: "200 OK trust me",
				ProofQuote:         `"father_name":"Demo Father"`,
				BaselineDifference: "baseline differs completely from proof response",
			},
			want: "medium",
		},
		{
			name: "missing baseline difference downgrades medium",
			in: FindingGateInput{
				Severity: "high", ResponseClassification: "real_data",
				ProofType: "auth_bypass", Evidence: "admin dashboard data rows here",
				ProofQuote: "admin dashboard data",
			},
			want: "medium",
		},
		{
			name: "missing CSP header caps low",
			in: FindingGateInput{
				Severity: "high", ResponseClassification: "real_data",
				ProofType: "config_exposure", Name: "Missing CSP header",
			},
			want: "low",
		},
		{
			name: "medium XSS mentioning CSP in summary is not hygiene",
			in: FindingGateInput{
				Severity: "medium", Name: "Reflected XSS",
				Summary: "Script executes despite CSP",
			},
			want: "medium",
		},
		{
			name: "moderate alias caps like medium on spa shell",
			in: FindingGateInput{
				Severity: "moderate", ResponseClassification: "spa_shell",
				Name: "Admin panel unauthenticated access",
			},
			want: "low",
		},
		{
			name: "stored XSS with confirmed impact keeps high",
			in: FindingGateInput{
				Severity: "high", ResponseClassification: "real_data",
				ProofType: "confirmed_impact", Name: "Stored XSS in admin panel",
				Evidence:           "admin browser executed payload marker xss-proof-123 on page load",
				ProofQuote:         "executed payload marker xss-proof-123",
				BaselineDifference: "random path returns shell without payload; unprivileged view does not execute the stored payload",
			},
			want: "high",
		},
		{
			name: "local PoC crash with patched-build baseline keeps high",
			in: FindingGateInput{
				Severity: "high", ResponseClassification: "command_output",
				ProofType: "confirmed_impact", Name: "Kernel PoC crash",
				Evidence:           "unpatched build: kernel BUG at poc_trigger line 42, system halted",
				ProofQuote:         "kernel BUG at poc_trigger",
				BaselineDifference: "patched build runs the same harness clean; no HTTP response involved, control is patched vs unpatched",
			},
			want: "high",
		},
		{
			name: "medium finding untouched",
			in:   FindingGateInput{Severity: "medium", Name: "phpMyAdmin exposed"},
			want: "medium",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ApplyFindingSeverityGate(c.in)
			if got.Severity != c.want {
				t.Fatalf("severity = %q, want %q (reason: %s)", got.Severity, c.want, got.Reason)
			}
			if got.Severity != c.in.Severity && !got.Downgraded {
				t.Fatalf("downgrade not flagged")
			}
		})
	}
}
