package server

import (
	"io"
	"math"
	"sync"
	"testing"
)

func TestLogSinkUnsubscribeDuringAddDoesNotPanic(t *testing.T) {
	s := &logSinkT{cap: 8, subs: map[chan LogLine]struct{}{}, out: io.Discard}
	var wg sync.WaitGroup
	for range 32 {
		_, unsub := s.subscribe()
		wg.Go(func() {
			unsub()
		})
		s.add(LogLine{Text: "line"})
	}
	wg.Wait()
	s.add(LogLine{Text: "after"})
}

func TestLogSinkRecentWindow(t *testing.T) {
	s := &logSinkT{cap: 3}
	if lines, cursor := s.recent(0, 1); lines != nil || cursor != 0 {
		t.Fatalf("empty sink = (%v, %d)", lines, cursor)
	}
	for range 5 {
		s.add(LogLine{Text: "original"})
	}
	last := s.seq
	for _, tc := range []struct {
		since int64
		limit int
		want  int
	}{
		{math.MinInt64, 0, 3},
		{0, -1, 3},
		{0, 1, 1},
		{last - 3, 10, 3},
		{last - 2, 1, 1},
		{last - 2, 3, 2},
		{last, 3, 0},
		{math.MaxInt64, 3, 0},
	} {
		lines, cursor := s.recent(tc.since, tc.limit)
		if len(lines) != tc.want || cursor != last {
			t.Fatalf("recent(%d, %d) = (%v, %d), want %d lines and cursor %d", tc.since, tc.limit, lines, cursor, tc.want, last)
		}
		for i, line := range lines {
			if line.Seq != last-int64(tc.want-1-i) || line.Text != "original" {
				t.Fatalf("recent(%d, %d)[%d] = %+v", tc.since, tc.limit, i, line)
			}
			lines[i].Text = "caller mutation"
		}
	}
}

func TestLogSinkConcurrentDBQueueFollowsSequence(t *testing.T) {
	const producers, entries = 16, 128
	s := &logSinkT{cap: 32, dbCh: make(chan LogLine, producers*entries)}
	var writers sync.WaitGroup
	for range producers {
		writers.Go(func() {
			for range entries {
				s.add(LogLine{})
			}
		})
	}
	writers.Wait()
	if len(s.dbCh) != producers*entries {
		t.Fatalf("unexpected queue size %d", len(s.dbCh))
	}
	for i := range producers * entries {
		line := <-s.dbCh
		if want := int64(logRestoreLimit + i + 1); line.Seq != want {
			t.Fatalf("queue entry %d has sequence %d, want %d", i, line.Seq, want)
		}
	}
}

func TestLogSinkStampDBIDAfterEviction(t *testing.T) {
	s := &logSinkT{cap: 3, dbCh: make(chan LogLine, 1)}
	s.stampDBID(0, 5)
	for range 4 {
		s.add(LogLine{})
	}
	// A full DB queue does not stop the ring from advancing.
	evicted := <-s.dbCh
	s.stampDBID(evicted.Seq, 7)
	s.stampDBID(s.seq+1, 8)
	s.stampDBID(s.seq-1, 9)
	s.stampDBID(s.seq, 10)
	lines, _ := s.recent(0, 0)
	if len(lines) != 3 || lines[0].DBID != 0 || lines[1].DBID != 9 || lines[2].DBID != 10 {
		t.Fatalf("unexpected IDs after delayed writes: %+v", lines)
	}
}

func BenchmarkLogSinkStampDBID(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.stampDBID(s.seq, 10)
	}
}

func BenchmarkLogSinkRecentOne(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{Text: "log entry"})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.recent(0, 1)
	}
}
