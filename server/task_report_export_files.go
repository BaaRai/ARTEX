package server

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mkilijanek/artex/report"
)

// errReportTooLarge is returned when the uncompressed bundle would exceed the size limit. It becomes
// a 413, never a partial download.
var errReportTooLarge = errors.New("report export: the bundle exceeds the size limit")

// reportCellCap is the string cell cap in UTF-16 code units, measured after the guard prefix.
const reportCellCap = 32000

// sizeBudget counts the bytes of the bundle as they are produced and refuses the one that crosses
// the limit.
type sizeBudget struct{ used, max int64 }

func (b *sizeBudget) add(n int) error {
	b.used += int64(n)
	if b.used > b.max {
		return errReportTooLarge
	}
	return nil
}

// stagedFile is one member of the bundle on disk: created with O_EXCL and mode 0600 inside the
// private staging directory, hashed and counted as it is written.
type stagedFile struct {
	name   string
	path   string
	f      *os.File
	bw     *bufio.Writer
	hash   hash.Hash
	size   int64
	rows   int
	budget *sizeBudget // nil for a file whose size is counted elsewhere
	csv    *report.Writer
	closed bool
}

func createStagedFile(dir, name string, budget *sizeBudget) (*stagedFile, error) {
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create a staged file: %w", err)
	}
	s := &stagedFile{name: name, path: path, f: f, bw: bufio.NewWriterSize(f, 1<<16), hash: sha256.New(), budget: budget}
	s.csv = report.NewWriter(s, 0)
	return s, nil
}

// Write counts, hashes and stores the bytes; it is the sink of the CSV writer.
func (s *stagedFile) Write(p []byte) (int, error) {
	if s.budget != nil {
		if err := s.budget.add(len(p)); err != nil {
			return 0, err
		}
	}
	n, err := s.bw.Write(p)
	s.hash.Write(p[:n])
	s.size += int64(n)
	return n, err
}

// header writes the header row; the constant names go through the writer like any other text.
func (s *stagedFile) header(cols string) error {
	cells := make([]report.Cell, 0, strings.Count(cols, ",")+1)
	for _, c := range strings.Split(cols, ",") {
		cells = append(cells, report.Str(c))
	}
	return s.csv.Write(cells...)
}

// row writes one data row.
func (s *stagedFile) row(cells ...report.Cell) error {
	if err := s.csv.Write(cells...); err != nil {
		return err
	}
	s.rows++
	return nil
}

// raw appends bytes that are already CSV records (after the header has been flushed).
func (s *stagedFile) raw(p []byte) error {
	_, err := s.Write(p)
	return err
}

// finish flushes and closes the file. The first error wins; a flush error is never dropped.
func (s *stagedFile) finish() error {
	s.closed = true
	err := s.csv.Flush()
	if ferr := s.bw.Flush(); ferr != nil && err == nil {
		err = fmt.Errorf("flush a staged file: %w", ferr)
	}
	if cerr := s.f.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("close a staged file: %w", cerr)
	}
	return err
}

// finishPlain is finish for a file that is not CSV: nothing is written but what the caller wrote.
func (s *stagedFile) finishPlain() error {
	s.closed = true
	err := s.bw.Flush()
	if cerr := s.f.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("close a staged file: %w", cerr)
	}
	if err != nil {
		return fmt.Errorf("write a staged file: %w", err)
	}
	return nil
}

func (s *stagedFile) sum() string { return hex.EncodeToString(s.hash.Sum(nil)) }

// cellProc runs the string pipeline (scrub, normalisation, formula guard, cap) once per value and
// tallies what it changed. Output files only receive finished cells, so the tallies are per cell
// written, and the manifest counters come from here.
type cellProc struct {
	w         *report.Writer
	err       error
	guarded   int
	truncated int
}

func newCellProc(scrub *report.Scrubber) *cellProc {
	p := &cellProc{w: report.NewWriter(io.Discard, reportCellCap)}
	p.w.Scrub = func(s string) string {
		out, err := scrub.Scrub(s)
		if err != nil && p.err == nil {
			p.err = err
		}
		return out
	}
	return p
}

// text processes s and counts the result once.
func (p *cellProc) text(s string) report.Text {
	t := p.w.Text(s)
	p.again(t)
	return t
}

// again counts a cached result for one more cell it is written to.
func (p *cellProc) again(t report.Text) {
	if t.Guarded {
		p.guarded++
	}
	if t.Truncated {
		p.truncated++
	}
}

// str is a string cell.
func (p *cellProc) str(s string) report.Cell { return p.text(s).Cell }

// list is a list cell: the items joined with the list joiner.
func (p *cellProc) list(items []string) report.Cell {
	return p.str(strings.Join(items, report.CSVListJoiner))
}

// long is a long-text column: the cell and its truncated, bytes and guarded flags.
func (p *cellProc) long(s string) []report.Cell { return longCells(p.text(s)) }

func longCells(t report.Text) []report.Cell {
	return []report.Cell{t.Cell, report.Bool(t.Truncated), report.Int(int64(t.Bytes)), report.Bool(t.Guarded)}
}

// failed returns the error of the scrubber, if one occurred while cells were processed.
func (p *cellProc) failed() error {
	if p.err != nil {
		return fmt.Errorf("%w: %w", errScrubFailed, p.err)
	}
	return nil
}

var emptyCell = report.Str("")

// idCell is an id, empty when the id is zero (no reference).
func idCell(v int64) report.Cell {
	if v == 0 {
		return emptyCell
	}
	return report.Int(v)
}

func ptrIDCell(v *int64) report.Cell {
	if v == nil {
		return emptyCell
	}
	return report.Int(*v)
}

func ptrIntCell(v *int) report.Cell {
	if v == nil {
		return emptyCell
	}
	return report.Int(int64(*v))
}

func ptrTimeCell(v *time.Time) report.Cell {
	if v == nil {
		return report.Time(time.Time{})
	}
	return report.Time(*v)
}

func reportIDStrings(ids []int64) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = fmt.Sprint(id)
	}
	return out
}

// recEncoder encodes records the way an output file does, for the records that wait for the on-disk
// sort. The first record the encoder writes carries the byte order mark of its writer; it is
// removed here, because the output file writes its own.
type recEncoder struct {
	buf bytes.Buffer
	w   *report.Writer
	bom bool
}

func newRecEncoder() *recEncoder {
	e := &recEncoder{}
	e.w = report.NewWriter(&e.buf, 0)
	return e
}

// fields encodes cells as one record without the record end: a fragment that can be joined to
// others with a comma.
func (e *recEncoder) fields(cells ...report.Cell) ([]byte, error) {
	e.buf.Reset()
	if err := e.w.Write(cells...); err != nil {
		return nil, err
	}
	if err := e.w.Flush(); err != nil {
		return nil, err
	}
	b := e.buf.Bytes()
	if !e.bom {
		// the writer puts the byte order mark before its first record only
		e.bom = true
		b = bytes.TrimPrefix(b, []byte("\xEF\xBB\xBF"))
	}
	b = bytes.TrimSuffix(b, []byte("\r\n"))
	return append([]byte(nil), b...), nil
}
