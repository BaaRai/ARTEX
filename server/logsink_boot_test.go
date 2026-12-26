package server

import "testing"

// A client tells the lines of two server processes apart by their boot ID,
// because both number them from the same start.
func TestLogSinkStampsBootID(t *testing.T) {
	if logSink.boot == "" {
		t.Fatal("the process log sink has no boot ID")
	}
	s := &logSinkT{cap: 4, boot: "b1"}
	s.add(LogLine{Text: "started"})
	if lines, _ := s.recent(0, 0); len(lines) != 1 || lines[0].Boot != "b1" {
		t.Fatalf("lines = %+v, want one with boot b1", lines)
	}
}
