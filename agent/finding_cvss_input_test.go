package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Unit proof (no PostgreSQL needed) that a non-string cvss_vector is
// rejected as optional metadata instead of failing the whole
// report_finding decode, while absent/null/blank stay silent and a valid
// string is canonicalized.
func TestDecodeCVSSVectorInput(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		raw        string // "" means the field was absent
		wantVector string
		wantErr    bool
	}{
		{"absent", "", "", false},
		{"null", `null`, "", false},
		{"blank", `"  "`, "", false},
		{"valid", `"CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N"`, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", false},
		{"invalid string", `"9.8"`, "", true},
		{"number", `9.8`, "", true},
		{"object", `{"score":9.8}`, "", true},
		{"array", `["CVSS:3.1/AV:N"]`, "", true},
		{"bool", `true`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var raw json.RawMessage
			if tc.raw != "" {
				raw = json.RawMessage(tc.raw)
			}
			vector, cvssErr := decodeCVSSVectorInput(raw)
			if vector != tc.wantVector {
				t.Fatalf("vector = %q, want %q", vector, tc.wantVector)
			}
			if tc.wantErr && cvssErr == "" {
				t.Fatalf("expected cvss error for %s, got none", tc.raw)
			}
			if !tc.wantErr && cvssErr != "" {
				t.Fatalf("unexpected cvss error for %s: %s", tc.raw, cvssErr)
			}
		})
	}
}

func TestCVSSErrorWithOutcome(t *testing.T) {
	t.Parallel()
	if got := cvssErrorWithOutcome("", false); got != "" {
		t.Fatalf("empty error gained an outcome: %q", got)
	}
	if got := cvssErrorWithOutcome("bad vector", false); !strings.Contains(got, "was recorded without a CVSS vector") {
		t.Fatalf("recorded outcome = %q", got)
	}
	dup := cvssErrorWithOutcome("bad vector", true)
	if strings.Contains(dup, "was recorded without") ||
		!strings.Contains(dup, "no new finding was registered") ||
		!strings.Contains(dup, "existing finding's CVSS vector was not updated") ||
		strings.Contains(dup, "existing finding was not updated") {
		t.Fatalf("duplicate outcome contradicts itself: %q", dup)
	}
}

// A model that supplies cvss_vector as a number/object (e.g. the score 9.8
// instead of a vector) must not lose the confirmed finding: the optional
// CVSS metadata is dropped with cvss_error and the finding is recorded
// without a vector, exactly like an invalid vector string.
func TestReportFindingNonStringCVSSVectorFallsBack(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{"number", `9.8`},
		{"object", `{"score":9.8}`},
		{"array", `["CVSS:3.1/AV:N"]`},
		{"bool", `true`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			t.Cleanup(func() { _ = d.Close() })
			task, err := d.CreateTaskWithOptions("non-string cvss "+tc.name, "fixture", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = d.DeleteFindingsByTask(task.ID)
				_ = d.DeleteTask(task.ID)
			})
			ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
			ts.SetTaskID(task.ID)

			body := `{"vulnclass":"SQLI","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable","evidence":"UNION returns rows","cvss_vector":` + tc.value + `}`
			res := callGuardTool(t, ts.addFinding(), body)
			if res.IsError {
				t.Fatalf("non-string cvss_vector rejected the finding: %s", res.Flatten())
			}
			text := res.Flatten()
			if !strings.HasPrefix(text, "finding recorded: ") {
				t.Fatalf("finding not recorded: %s", text)
			}
			if !strings.Contains(text, `"cvss_error"`) || !strings.Contains(text, "recorded without a CVSS vector") {
				t.Fatalf("expected cvss_error noting the dropped vector, got: %s", text)
			}
			if nodes := findingNodes(t, ts); len(nodes) != 1 {
				t.Fatalf("expected 1 recorded finding, got %d", len(nodes))
			}
		})
	}
}

// Absent, null, and valid-string cvss_vector keep their existing behavior:
// no cvss_error, and a valid vector is stored canonically.
func TestReportFindingCVSSVectorAbsentNullAndValid(t *testing.T) {
	cases := []struct {
		name      string
		field     string
		wantInOut string
	}{
		{"absent", ``, ""},
		{"null", `,"cvss_vector":null`, ""},
		{"valid", `,"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`, `"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			t.Cleanup(func() { _ = d.Close() })
			task, err := d.CreateTaskWithOptions("cvss "+tc.name, "fixture", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = d.DeleteFindingsByTask(task.ID)
				_ = d.DeleteTask(task.ID)
			})
			ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
			ts.SetTaskID(task.ID)

			body := `{"vulnclass":"SQLI","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable","evidence":"UNION returns rows"` + tc.field + `}`
			res := callGuardTool(t, ts.addFinding(), body)
			if res.IsError {
				t.Fatalf("report_finding failed: %s", res.Flatten())
			}
			text := res.Flatten()
			if strings.Contains(text, `"cvss_error"`) {
				t.Fatalf("unexpected cvss_error: %s", text)
			}
			if tc.wantInOut != "" && !strings.Contains(text, tc.wantInOut) {
				t.Fatalf("expected %s in result, got: %s", tc.wantInOut, text)
			}
			if nodes := findingNodes(t, ts); len(nodes) != 1 {
				t.Fatalf("expected 1 recorded finding, got %d", len(nodes))
			}
		})
	}
}

// ---- CWE id (#2085) ----
//
// The optional cwe argument is validated against the embedded MITRE pack the
// same way a vector is validated against the CVSS grammar: a bad id is dropped
// with a diagnostic and never loses the finding, and a vulnerability class is
// never turned into an id.

func TestDecodeCWEInput(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		raw     string // "" means the field was absent
		wantID  string
		wantErr bool
	}{
		{"absent", "", "", false},
		{"null", `null`, "", false},
		{"blank", `""`, "", false},
		{"valid", `"cwe-79"`, "CWE-79", false},
		{"padded", `"  CWE-89  "`, "CWE-89", false},
		{"absent id in pack", `"CWE-1336"`, "CWE-1336", false},
		{"id outside pack", `"CWE-99999"`, "", true},
		{"free-text class", `"SQLi"`, "", true},
		{"bare number", `"79"`, "", true},
		{"number", `79`, "", true},
		{"object", `{"id":"CWE-79"}`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var raw json.RawMessage
			if tc.raw != "" {
				raw = json.RawMessage(tc.raw)
			}
			id, cweErr := decodeCWEInput(raw)
			if id != tc.wantID {
				t.Fatalf("id = %q, want %q", id, tc.wantID)
			}
			if tc.wantErr && cweErr == "" {
				t.Fatalf("expected cwe error for %s, got none", tc.raw)
			}
			if !tc.wantErr && cweErr != "" {
				t.Fatalf("unexpected cwe error for %s: %s", tc.raw, cweErr)
			}
		})
	}
}

func TestCWSErrorWithOutcome(t *testing.T) {
	t.Parallel()
	if got := cweErrorWithOutcome("", false); got != "" {
		t.Fatalf("empty error gained an outcome: %q", got)
	}
	if got := cweErrorWithOutcome("unknown CWE-99999", false); !strings.Contains(got, "was recorded without a CWE id") {
		t.Fatalf("recorded outcome = %q", got)
	}
	dup := cweErrorWithOutcome("unknown CWE-99999", true)
	if strings.Contains(dup, "was recorded without") ||
		!strings.Contains(dup, "no new finding was registered") ||
		!strings.Contains(dup, "the existing finding was left unchanged") {
		t.Fatalf("duplicate outcome contradicts itself: %q", dup)
	}
}

// A model that supplies cwe as a number, an unknown id or a class name must not
// lose the confirmed finding: the id is dropped with cwe_error and the finding
// is still recorded, exactly like an invalid CVSS vector.
func TestReportFindingNonCatalogCWEStillRecords(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{"number", `79`},
		{"object", `{"id":"CWE-79"}`},
		{"unknown id", `"CWE-99999"`},
		{"class name", `"sqli"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			t.Cleanup(func() { _ = d.Close() })
			task, err := d.CreateTaskWithOptions("non-catalog cwe "+tc.name, "fixture", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = d.DeleteFindingsByTask(task.ID)
				_ = d.DeleteTask(task.ID)
			})
			ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
			ts.SetTaskID(task.ID)

			body := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable","evidence":"UNION returns rows","cwe":` + tc.value + `}`
			res := callGuardTool(t, ts.addFinding(), body)
			if res.IsError {
				t.Fatalf("non-catalog cwe rejected the finding: %s", res.Flatten())
			}
			text := res.Flatten()
			if !strings.HasPrefix(text, "finding recorded: ") {
				t.Fatalf("finding not recorded: %s", text)
			}
			if !strings.Contains(text, `"cwe_error"`) || !strings.Contains(text, "recorded without a CWE id") {
				t.Fatalf("expected cwe_error noting the dropped id, got: %s", text)
			}
			nodes := findingNodes(t, ts)
			if len(nodes) != 1 {
				t.Fatalf("expected 1 recorded finding, got %d", len(nodes))
			}
			got, err := d.GetFinding(nodes[0].FindingID)
			if err != nil {
				t.Fatal(err)
			}
			if got.CWE != "" {
				t.Fatalf("dropped id still stored: %q", got.CWE)
			}
		})
	}
}

// A cited id that IS in the catalog is stored on the standalone row and
// mirrored into the node payload, so both read paths show it. Absent and null
// keep the existing behavior: no cwe_error, no stored id.
func TestReportFindingCWEStoredAndMirrored(t *testing.T) {
	cases := []struct {
		name  string
		field string
		want  string
	}{
		{"absent", ``, ""},
		{"null", `,"cwe":null`, ""},
		{"cited id", `,"cwe":"CWE-89"`, "CWE-89"},
		{"lowercase id", `,"cwe":" cwe-79 "`, "CWE-79"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			t.Cleanup(func() { _ = d.Close() })
			task, err := d.CreateTaskWithOptions("cwe "+tc.name, "fixture", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = d.DeleteFindingsByTask(task.ID)
				_ = d.DeleteTask(task.ID)
			})
			ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
			ts.SetTaskID(task.ID)

			body := `{"vulnclass":"sqli","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable","evidence":"UNION returns rows"` + tc.field + `}`
			res := callGuardTool(t, ts.addFinding(), body)
			if res.IsError {
				t.Fatalf("report_finding failed: %s", res.Flatten())
			}
			text := res.Flatten()
			if strings.Contains(text, `"cwe_error"`) {
				t.Fatalf("unexpected cwe_error: %s", text)
			}
			nodes := findingNodes(t, ts)
			if len(nodes) != 1 {
				t.Fatalf("expected 1 recorded finding, got %d", len(nodes))
			}
			got, err := d.GetFinding(nodes[0].FindingID)
			if err != nil {
				t.Fatal(err)
			}
			if got.CWE != tc.want {
				t.Fatalf("stored cwe = %q, want %q", got.CWE, tc.want)
			}
			if tc.want == "" {
				return
			}
			var payload struct {
				CWE string `json:"cwe"`
			}
			if err := json.Unmarshal(nodes[0].Payload, &payload); err != nil {
				t.Fatal(err)
			}
			if payload.CWE != tc.want {
				t.Fatalf("node payload cwe = %q, want %q", payload.CWE, tc.want)
			}
		})
	}
}

// On a duplicate suppression the cwe_error must describe what actually
// happened: the submitted id was dropped, nothing new was registered, and the
// existing finding was left unchanged — not that a finding "was recorded
// without a CWE id".
func TestReportFindingDuplicateCWEErrorMatchesOutcome(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("duplicate cwe", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)

	first := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable to boolean SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatalf("first report_finding failed: %s", res.Flatten())
	}

	dup := `{"vulnclass":"sqli","severity":"high","name":"Re-verified login SQLi","summary":"Re-confirmed SQL injection on https://TARGET.LAB.LOCAL/api/login/?user=test","cwe":"CWE-99999"}`
	res := callGuardTool(t, ts.addFinding(), dup)
	if res.IsError {
		t.Fatalf("duplicate suppression returned error: %s", res.Flatten())
	}
	text := res.Flatten()
	if !strings.Contains(text, "duplicate_not_registered") {
		t.Fatalf("expected duplicate suppression, got: %s", text)
	}
	if !strings.Contains(text, `"cwe_error"`) {
		t.Fatalf("expected cwe_error for the rejected submitted id, got: %s", text)
	}
	if strings.Contains(text, "was recorded without a CWE id") {
		t.Fatalf("cwe_error contradicts the duplicate outcome: %s", text)
	}
	if !strings.Contains(text, "no new finding was registered") || !strings.Contains(text, "the existing finding was left unchanged") {
		t.Fatalf("cwe_error must tie the rejection to the duplicate outcome, got: %s", text)
	}
	if nodes := findingNodes(t, ts); len(nodes) != 1 {
		t.Fatalf("expected still 1 finding after duplicate, got %d", len(nodes))
	}
}

func TestReportFindingDuplicateCVSSErrorMatchesOutcome(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("duplicate cvss", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)

	first := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable to boolean SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatalf("first report_finding failed: %s", res.Flatten())
	}

	dup := `{"vulnclass":"sqli","severity":"high","name":"Re-verified login SQLi","summary":"Re-confirmed SQL injection on https://TARGET.LAB.LOCAL/api/login/?user=test","cvss_vector":9.8}`
	res := callGuardTool(t, ts.addFinding(), dup)
	if res.IsError {
		t.Fatalf("duplicate suppression returned error: %s", res.Flatten())
	}
	text := res.Flatten()
	if !strings.Contains(text, "duplicate_not_registered") {
		t.Fatalf("expected duplicate suppression, got: %s", text)
	}
	if !strings.Contains(text, `"cvss_error"`) {
		t.Fatalf("expected cvss_error for the rejected submitted vector, got: %s", text)
	}
	if strings.Contains(text, "was recorded without a CVSS vector") {
		t.Fatalf("cvss_error contradicts the duplicate outcome: %s", text)
	}
	if !strings.Contains(text, "no new finding was registered") || !strings.Contains(text, "existing finding's CVSS vector was not updated") || strings.Contains(text, "existing finding was not updated") {
		t.Fatalf("cvss_error must tie the rejection to the duplicate outcome, got: %s", text)
	}
	if nodes := findingNodes(t, ts); len(nodes) != 1 {
		t.Fatalf("expected still 1 finding after duplicate, got %d", len(nodes))
	}
}
