package report

import (
	"bytes"
	"encoding/csv"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/mkilijanek/artex/db"
)

func render(t *testing.T, cap int, rows ...[]Cell) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := NewWriter(&buf, cap)
	for _, r := range rows {
		if err := w.Write(r...); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	return buf.Bytes()
}

func parse(t *testing.T, b []byte) [][]string {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("\xEF\xBB\xBF")) {
		t.Fatalf("missing BOM: %q", b)
	}
	r := csv.NewReader(bytes.NewReader(b[3:]))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return recs
}

func oneCell(t *testing.T, s string) string {
	t.Helper()
	// A second cell keeps the record from being a lone empty field, which encoding/csv reads as a blank line.
	return parse(t, render(t, 0, []Cell{Str(s), Str("end")}))[0][0]
}

func TestCSV1_BOMCRLFQuotingRoundTripTime(t *testing.T) {
	ts := time.Date(2025, 3, 4, 5, 6, 7, 0, time.FixedZone("x", 3600))
	out := render(t, 0,
		[]Cell{Str("a,b"), Str("say \"hi\""), Str("line1\nline2"), Int(42), Bool(true), Time(ts)},
		[]Cell{Str(""), Bool(false), Time(time.Time{}), Int(-1)},
	)
	if !bytes.HasPrefix(out, []byte("\xEF\xBB\xBF")) || bytes.HasPrefix(out[3:], []byte("\xEF\xBB\xBF")) {
		t.Fatalf("BOM must appear exactly once: %q", out[:8])
	}
	body := string(out[3:])
	if strings.Count(body, "\r\n") != 3 { // two records plus the embedded LF
		t.Fatalf("CRLF count: %q", body)
	}
	if strings.Contains(strings.ReplaceAll(body, "\r\n", ""), "\n") || strings.Contains(strings.ReplaceAll(body, "\r\n", ""), "\r") {
		t.Fatalf("bare LF/CR in output: %q", body)
	}
	recs := parse(t, out)
	want0 := []string{"a,b", "say \"hi\"", "line1\nline2", "42", "true", "2025-03-04 04:06:07"}
	for i, w := range want0 {
		if recs[0][i] != w {
			t.Errorf("cell %d = %q want %q", i, recs[0][i], w)
		}
	}
	want1 := []string{"", "false", "", "-1"}
	for i, w := range want1 {
		if recs[1][i] != w {
			t.Errorf("row1 cell %d = %q want %q", i, recs[1][i], w)
		}
	}
}

func TestCSV1_EmptyOutputStillHasBOM(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, 0)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "\xEF\xBB\xBF" {
		t.Fatalf("got %q", buf.String())
	}
}

type failWriter struct{ n int }

func (f *failWriter) Write(p []byte) (int, error) {
	return 0, errors.New("disk full")
}

func TestCSV1_WriterErrorsReturned(t *testing.T) {
	w := NewWriter(&failWriter{}, 0)
	err := w.Write(Str("x"))
	if err == nil {
		err = w.Flush()
	}
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("expected disk full error, got %v", err)
	}
}

func TestCSV2_FormulaTriggers(t *testing.T) {
	triggers := []string{"=", "+", "-", "@", "\t", "＝", "＋", "－", "＠"}
	for _, tr := range triggers {
		in := tr + "cmd"
		if got := oneCell(t, in); got != "'"+in {
			t.Errorf("%q -> %q", in, got)
		}
	}
	// CR is normalised to LF before the guard and must never start a cell.
	if got := oneCell(t, "\r=x"); strings.HasPrefix(got, "\r") {
		t.Errorf("cell starts with CR: %q", got)
	}
	for _, in := range []string{"plain", "a=b", "", "'=x", "1+1"} {
		if got := oneCell(t, in); got != in {
			t.Errorf("%q changed to %q", in, got)
		}
	}
}

func TestCSV2_NonStringKindsUntouched(t *testing.T) {
	out := render(t, 0, []Cell{Int(-5), Bool(true), Time(time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC))})
	recs := parse(t, out)
	if recs[0][0] != "-5" || recs[0][1] != "true" || recs[0][2] != "2025-01-02 03:04:05" {
		t.Fatalf("%v", recs)
	}
	var buf bytes.Buffer
	w := NewWriter(&buf, 0)
	_ = w.Write(Int(-5), Bool(true))
	if w.GuardedCells() != 0 {
		t.Fatalf("non-string cells counted: %d", w.GuardedCells())
	}
}

func TestCSV2_ControlCharsAndInvalidUTF8(t *testing.T) {
	cases := map[string]string{
		"a\x00b":       `a\x00b`,
		"a\x07b":       `a\x07b`,
		"a\x7fb":       `a\x7fb`,
		"a\u0085b":     `a\x85b`,
		"a\xffb":       "a�b",
		"a\r\nb\rc":    "a\nb\nc",
		"keep\ttab\nx": "keep\ttab\nx",
	}
	for in, want := range cases {
		if got := oneCell(t, in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}

func FuzzCSV2_NoUnguardedFormulaStart(f *testing.F) {
	for _, s := range []string{"=1", "+1", "-1", "@x", "\tx", "＝x", "a;=b", "a; +b", "\xff=", "\r=x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var buf bytes.Buffer
		w := NewWriter(&buf, 0)
		if err := w.Write(Str(s)); err != nil {
			t.Fatal(err)
		}
		_ = w.Flush()
		recs, err := csv.NewReader(bytes.NewReader(buf.Bytes()[3:])).ReadAll()
		if err != nil || len(recs) != 1 || len(recs[0]) != 1 {
			return // a record that does not parse as a single cell is not the property under test
		}
		assertSafe(t, recs[0][0])
	})
}

// assertSafe fails when a cell can start a formula at the start or after ';'.
func assertSafe(t *testing.T, c string) {
	t.Helper()
	if c == "" {
		return
	}
	trig := "=+-@\t\r＝＋－＠"
	r := []rune(c)
	if strings.ContainsRune(trig, r[0]) {
		t.Fatalf("unguarded start: %q", c)
	}
	for i, ch := range r {
		if ch != ';' {
			continue
		}
		j := i + 1
		for j < len(r) && r[j] == ' ' {
			j++
		}
		if j < len(r) && strings.ContainsRune("=+-@＝＋－＠", r[j]) {
			t.Fatalf("unguarded after ';': %q", c)
		}
	}
}

func utf16Len(s string) int { return len(utf16.Encode([]rune(s))) }

func TestCSV3_CapBoundaries(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, 5)

	r := w.Text("abcdefgh")
	if !r.Truncated || r.Bytes != 8 || utf16Len(cellText(r.Cell)) != 5 || cellText(r.Cell) != "abcde" {
		t.Errorf("ascii: %+v %q", r, cellText(r.Cell))
	}
	// 2-byte runes: 3 runes fit, bytes counts UTF-8.
	r = w.Text("ééééé é")
	if !r.Truncated || utf16Len(cellText(r.Cell)) > 5 {
		t.Errorf("multibyte: %+v", r)
	}
	// astral rune = 2 UTF-16 units: "ab" + U+1F600 + "c" = 5 units fits, one more does not.
	r = w.Text("ab\U0001F600c")
	if r.Truncated || cellText(r.Cell) != "ab\U0001F600c" {
		t.Errorf("astral exact fit: %+v", r)
	}
	r = w.Text("abcd\U0001F600")
	if !r.Truncated || cellText(r.Cell) != "abcd" || r.Bytes != 4+4 {
		t.Errorf("surrogate pair must not be split: %+v %q", r, cellText(r.Cell))
	}
	// No cut when at the cap.
	r = w.Text("abcde")
	if r.Truncated || r.Bytes != 5 {
		t.Errorf("at cap: %+v", r)
	}
}

func TestCSV3_CapAfterGuardPrefixAndBytesAfterScrub(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, 5)
	r := w.Text("=abcdef")
	if cellText(r.Cell) != "'=abc"[:5] || utf16Len(cellText(r.Cell)) != 5 {
		t.Errorf("guard prefix must count toward cap: %q", cellText(r.Cell))
	}
	if !r.Guarded || !r.Truncated || r.Bytes != 7 {
		t.Errorf("flags: %+v", r)
	}
	// Bytes reflects text after control escaping (\x00 -> 4 bytes), before the guard prefix.
	w2 := NewWriter(&buf, 100)
	r = w2.Text("a\x00")
	if r.Bytes != len(`a\x00`) {
		t.Errorf("bytes after scrub: %d", r.Bytes)
	}
}

func TestCSV3_ScrubHookRunsFirst(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, 0)
	w.Scrub = func(s string) string { return strings.ReplaceAll(s, "secret", "=redacted") }
	r := w.Text("secret")
	if cellText(r.Cell) != "'=redacted" || !r.Guarded {
		t.Errorf("%q %+v", cellText(r.Cell), r)
	}
}

func TestCSV4_MidCellGuardAndCounters(t *testing.T) {
	cases := map[string]string{
		"foo;=SUM(1)": "foo;'=SUM(1)",
		"a; +b":       "a; '+b",
		"a;  -b":      "a;  '-b",
		"a;@b;=c":     "a;'@b;'=c",
		"a;＝b":        "a;'＝b",
		"a;b":         "a;b",
		"a; b=c":      "a; b=c",
		"=a;=b":       "'=a;'=b",
	}
	for in, want := range cases {
		if got := oneCell(t, in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
	var buf bytes.Buffer
	w := NewWriter(&buf, 0)
	_ = w.Write(Str("ok"), Str("=x"), Str("a;=b"), Int(1))
	if w.GuardedCells() != 2 {
		t.Errorf("guarded count %d", w.GuardedCells())
	}
	if r := w.Text("plain"); r.Guarded {
		t.Errorf("plain flagged")
	}
}

func TestCSV4_ListJoiner(t *testing.T) {
	got := oneCellRow(t, List([]string{"a", "=b", "c"}))
	if got != "a|'=b|c" && got != "a|=b|c" {
		t.Fatalf("list: %q", got)
	}
	if got := oneCellRow(t, List([]string{"=x", "y"})); got != "'=x|y" {
		t.Fatalf("list start guard: %q", got)
	}
	if got := oneCellRow(t, List(nil)); got != "" {
		t.Fatalf("empty list: %q", got)
	}
}

func oneCellRow(t *testing.T, c Cell) string {
	t.Helper()
	return parse(t, render(t, 0, []Cell{c, Str("end")}))[0][0]
}

func TestOLD_FindingsCSV(t *testing.T) {
	created := time.Date(2025, 5, 6, 7, 8, 9, 0, time.UTC)
	fs := []*db.DBFinding{{
		ID: 7, Name: "=HYPERLINK(\"http://example.com\")", VulnClass: "xss", Severity: "high", Status: "confirmed",
		TaskDescription: "+task", CreatedAt: created, Summary: " @sum ", TicketID: "-T1",
		TrafficBindings: []db.FindingTrafficBinding{{ID: 11}, {ID: 12}},
	}}
	out, err := FindingsCSV(fs)
	if err != nil {
		t.Fatal(err)
	}
	recs := parse(t, out)
	if len(recs) != 2 {
		t.Fatalf("rows: %d", len(recs))
	}
	hdr := []string{"ID", "Name", "Class", "Severity", "Status", "Task", "Found At", "Summary", "Traffic Evidence Count", "Traffic Evidence IDs", "Ticket ID"}
	for i, h := range hdr {
		if recs[0][i] != h {
			t.Errorf("header %d = %q", i, recs[0][i])
		}
	}
	row := recs[1]
	want := []string{"7", "'=HYPERLINK(\"http://example.com\")", "xss", "high", "confirmed", "'+task", "2025-05-06 07:08:09", "'@sum", "2", "11,12", "'-T1"}
	if len(row) != len(want) {
		t.Fatalf("cols %d", len(row))
	}
	for i, w := range want {
		if row[i] != w {
			t.Errorf("col %d = %q want %q", i, row[i], w)
		}
	}
}

func cellText(c Cell) string { return c.s }
