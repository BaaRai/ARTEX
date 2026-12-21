package db

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

// recSkipper records the messages SkipPGUnavailable / SkipNoPG emit instead
// of ending the test, so both the skip and the fatal path can be asserted.
type recSkipper struct {
	skips, fatals []string
}

func (r *recSkipper) Helper() {}

func (r *recSkipper) Skip(args ...any) {
	r.skips = append(r.skips, fmt.Sprint(args...))
}

func (r *recSkipper) Skipf(format string, args ...any) {
	r.skips = append(r.skips, fmt.Sprintf(format, args...))
}

func (r *recSkipper) Fatalf(format string, args ...any) {
	r.fatals = append(r.fatals, fmt.Sprintf(format, args...))
}

var errDial = errors.New("dial tcp 127.0.0.1:1: connect: connection refused")

func wantMsgs(t *testing.T, field string, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %#v, want %#v", field, got, want)
	}
}

func TestSkipPG_RequireFails(t *testing.T) {
	t.Setenv("ARTEX_REQUIRE_PG", "1")
	r := &recSkipper{}
	SkipPGUnavailable(r, errDial)
	wantMsgs(t, "fatals", r.fatals, []string{"postgres required (ARTEX_REQUIRE_PG=1) but unavailable: dial tcp 127.0.0.1:1: connect: connection refused"})
	wantMsgs(t, "skips", r.skips, nil)
}

// Twin of TestSkipPG_RequireFails: without the variable the same error skips.
func TestSkipPG_DefaultSkips(t *testing.T) {
	t.Setenv("ARTEX_REQUIRE_PG", "")
	r := &recSkipper{}
	SkipPGUnavailable(r, errDial)
	wantMsgs(t, "skips", r.skips, []string{"postgres unavailable (dial tcp 127.0.0.1:1: connect: connection refused)"})
	wantMsgs(t, "fatals", r.fatals, nil)
}

func TestSkipPG_NilErrNoop(t *testing.T) {
	t.Setenv("ARTEX_REQUIRE_PG", "1")
	r := &recSkipper{}
	SkipPGUnavailable(r, nil)
	wantMsgs(t, "skips", r.skips, nil)
	wantMsgs(t, "fatals", r.fatals, nil)
}

func TestSkipNoPG_Require(t *testing.T) {
	t.Setenv("ARTEX_REQUIRE_PG", "1")
	r := &recSkipper{}
	SkipNoPG(r)
	wantMsgs(t, "fatals", r.fatals, []string{"postgres required (ARTEX_REQUIRE_PG=1) but unavailable"})
	wantMsgs(t, "skips", r.skips, nil)
}

// Twin of TestSkipNoPG_Require: without the variable SkipNoPG skips.
func TestSkipNoPG_DefaultSkips(t *testing.T) {
	t.Setenv("ARTEX_REQUIRE_PG", "")
	r := &recSkipper{}
	SkipNoPG(r)
	wantMsgs(t, "skips", r.skips, []string{"postgres unavailable"})
	wantMsgs(t, "fatals", r.fatals, nil)
}
