package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// CSVTimeLayout is the fixed layout of Time cells; they are always written in UTC.
const CSVTimeLayout = "2006-01-02 15:04:05"

// CSVListJoiner separates the elements of a list cell.
const CSVListJoiner = "|"

type cellKind uint8

const (
	kindStr  cellKind = iota // free text: runs the full pipeline when written
	kindDone                 // text that already went through the pipeline (only Writer.Text makes it)
	kindInt
	kindBool
	kindTime
)

// Cell is one typed CSV value. There is deliberately no constructor for an unguarded string:
// only Int, Bool and Time skip the formula guard.
type Cell struct {
	kind cellKind
	s    string
	i    int64
	b    bool
	t    time.Time
}

// Str is free text. It is scrubbed, normalised, formula-guarded and capped when written.
func Str(s string) Cell { return Cell{kind: kindStr, s: s} }

// List is a list cell: the elements joined with CSVListJoiner and treated as one Str.
func List(items []string) Cell { return Str(strings.Join(items, CSVListJoiner)) }

func Int(i int64) Cell { return Cell{kind: kindInt, i: i} }

func Bool(b bool) Cell { return Cell{kind: kindBool, b: b} }

// Time is written in UTC with CSVTimeLayout; the zero time is an empty cell (NULL).
func Time(t time.Time) Cell { return Cell{kind: kindTime, t: t} }

// Text is the result of processing one string cell.
type Text struct {
	Cell      Cell // ready to pass to Write; it is not processed a second time
	Guarded   bool // the formula guard changed the cell (at the start or after ';')
	Truncated bool // the cell cap cut the text
	Bytes     int  // UTF-8 size of the text after scrub and control escaping, before guard and cap
}

// Writer writes RFC 4180 CSV with a UTF-8 BOM and CRLF record ends. Every error is returned.
type Writer struct {
	// Scrub, when set, runs first on every string cell (secrets policy).
	Scrub func(string) string

	out       io.Writer
	cw        *csv.Writer
	cap       int // maximum UTF-16 code units per string cell; <= 0 means no cap
	bomDone   bool
	guarded   int
	truncated int
}

// NewWriter returns a Writer. cellCap is the string cell cap in UTF-16 code units, measured after the guard
// prefix; zero or negative disables the cap.
func NewWriter(out io.Writer, cellCap int) *Writer {
	cw := csv.NewWriter(out)
	cw.UseCRLF = true
	return &Writer{out: out, cw: cw, cap: cellCap}
}

// GuardedCells is the number of string cells the formula guard changed so far.
func (w *Writer) GuardedCells() int { return w.guarded }

// TruncatedCells is the number of string cells the cap cut so far.
func (w *Writer) TruncatedCells() int { return w.truncated }

func (w *Writer) writeBOM() error {
	if w.bomDone {
		return nil
	}
	w.bomDone = true
	if _, err := io.WriteString(w.out, "\xEF\xBB\xBF"); err != nil {
		return fmt.Errorf("csv: write BOM: %w", err)
	}
	return nil
}

// Text runs the string pipeline: scrub, invalid UTF-8, CR/CRLF to LF, control escaping, formula guard, cap.
// It updates the counters.
func (w *Writer) Text(s string) Text {
	if w.Scrub != nil {
		s = w.Scrub(s)
	}
	s = strings.ToValidUTF8(s, "�")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = escapeControls(s)
	res := Text{Bytes: len(s)}

	g, changed := guardFormula(s)
	res.Guarded = changed
	if changed {
		w.guarded++
	}
	if w.cap > 0 {
		if cut, ok := capUTF16(g, w.cap); ok {
			g = cut
			res.Truncated = true
			w.truncated++
		}
	}
	res.Cell = Cell{kind: kindDone, s: g}
	return res
}

// Write writes one record.
func (w *Writer) Write(cells ...Cell) error {
	if err := w.writeBOM(); err != nil {
		return err
	}
	rec := make([]string, len(cells))
	for i, c := range cells {
		switch c.kind {
		case kindStr:
			rec[i] = w.Text(c.s).Cell.s
		case kindDone:
			rec[i] = c.s
		case kindInt:
			rec[i] = strconv.FormatInt(c.i, 10)
		case kindBool:
			rec[i] = strconv.FormatBool(c.b)
		case kindTime:
			if !c.t.IsZero() {
				rec[i] = c.t.UTC().Format(CSVTimeLayout)
			}
		}
	}
	if err := w.cw.Write(rec); err != nil {
		return fmt.Errorf("csv: write record: %w", err)
	}
	return nil
}

// Flush writes buffered data (and the BOM if nothing was written yet) and returns any write error.
func (w *Writer) Flush() error {
	if err := w.writeBOM(); err != nil {
		return err
	}
	w.cw.Flush()
	if err := w.cw.Error(); err != nil {
		return fmt.Errorf("csv: flush: %w", err)
	}
	return nil
}

// escapeControls makes C0 controls (except TAB and LF), DEL and C1 controls visible as \xNN.
func escapeControls(s string) string {
	clean := true
	for _, r := range s {
		if isEscapedControl(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if isEscapedControl(r) {
			fmt.Fprintf(&b, `\x%02x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isEscapedControl(r rune) bool {
	return (r < 0x20 && r != '\t' && r != '\n') || (r >= 0x7f && r <= 0x9f)
}

func isFormulaTrigger(r rune) bool {
	switch r {
	case '=', '+', '-', '@', '＝', '＋', '－', '＠':
		return true
	}
	return false
}

// guardFormula prefixes "'" when the cell starts with a formula trigger, TAB or CR, and inserts "'" before a
// trigger that follows ';' (after optional spaces). It reports whether it changed the text.
func guardFormula(s string) (string, bool) {
	var b strings.Builder
	changed := false
	rs := []rune(s)
	if len(rs) > 0 && (isFormulaTrigger(rs[0]) || rs[0] == '\t' || rs[0] == '\r') {
		b.WriteByte('\'')
		changed = true
	}
	afterSemi := false
	for _, r := range rs {
		switch {
		case r == ';':
			afterSemi = true
		case r == ' ' && afterSemi:
			// optional spaces between ';' and the trigger
		default:
			if afterSemi && isFormulaTrigger(r) {
				b.WriteByte('\'')
				changed = true
			}
			afterSemi = false
		}
		b.WriteRune(r)
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

// capUTF16 cuts s on a rune boundary so that it has at most limit UTF-16 code units.
func capUTF16(s string, limit int) (string, bool) {
	units := 0
	for i, r := range s {
		n := 1
		if r >= 0x10000 {
			n = 2
		}
		if units+n > limit {
			return s[:i], true
		}
		units += n
	}
	return s, false
}
