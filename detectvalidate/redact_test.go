package detectvalidate

import (
	"strings"
	"testing"
)

func TestRedactCell(t *testing.T) {
	for in, leak := range map[string]string{
		"Authorization: Bearer abcdef1234567890xyz":                      "abcdef1234567890",
		"password=hunter2hunter2&x=1":                                    "hunter2",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig123456": "eyJzdWIi",
		"mail alice@example.org now":                                     "alice@",
		"Cookie: SESSION=deadbeefdeadbeefdeadbeefdeadbeef":               "deadbeef",
		"key AKIAABCDEFGHIJKLMNOP end":                                   "AKIAABCDEFGHIJKLMNOP",
		"-----BEGIN RSA PRIVATE KEY-----":                                "PRIVATE KEY",
	} {
		if got := RedactCell(in); strings.Contains(got, leak) {
			t.Errorf("%q still holds %q: %q", in, leak, got)
		}
	}
	if got := RedactCell("GET /index.html 200"); got != "GET /index.html 200" {
		t.Errorf("harmless text changed: %q", got)
	}
	if got := RedactCell(strings.Repeat("é", 2000)); len([]rune(got)) > MaxCellChars+20 {
		t.Errorf("cell not capped: %d", len([]rune(got)))
	}
}

func TestSampleRowsCapsAndDefaultsToNothing(t *testing.T) {
	cols := []string{"Url", "ApiKey", "Note"}
	var rows [][]any
	for i := 0; i < 50; i++ {
		rows = append(rows, []any{"/a", "sekret", float64(i)})
	}
	wide := make([]any, 40)
	if got := SampleRows(make([]string, 40), [][]any{wide}, 1); len(got[0]) != MaxSampleCols {
		t.Errorf("columns = %d", len(got[0]))
	}
	if SampleRows(cols, rows, 0) != nil {
		t.Error("n=0 must keep no rows")
	}
	out := SampleRows(cols, rows, 1000)
	if len(out) != MaxSampleRowsHard {
		t.Errorf("rows = %d, want hard cap %d", len(out), MaxSampleRowsHard)
	}
	if out[0][1] != redactedColumnToken || out[0][0] != "/a" || out[0][2] != "0" {
		t.Errorf("row 0 = %v", out[0])
	}
}
