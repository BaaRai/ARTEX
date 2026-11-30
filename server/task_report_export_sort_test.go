package server

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

// The on-disk sort orders records by (k1, k2, part) across fixed-size chunks.
func TestReportExportSorterMergesChunksInKeyOrder(t *testing.T) {
	dir := t.TempDir()
	x := newExtSorter(dir, 200)
	type rec struct {
		k1, k2 int64
		part   byte
		data   []byte
	}
	var want []rec
	seed := uint64(7)
	next := func(n uint64) int64 {
		seed = seed*6364136223846793005 + 1442695040888963407
		return int64((seed >> 33) % n)
	}
	seen := map[[3]int64]bool{}
	for len(want) < 400 {
		r := rec{k1: next(40), k2: next(30), part: byte(next(2))}
		k := [3]int64{r.k1, r.k2, int64(r.part)}
		if seen[k] {
			continue
		}
		seen[k] = true
		// binary content, CR, LF and a record larger than the chunk size
		r.data = []byte(fmt.Sprintf("record %d/%d/%d\r\n\x00\xff,\"quoted\"\r\n", r.k1, r.k2, r.part))
		if len(want)%97 == 0 {
			r.data = bytes.Repeat(r.data, 20)
		}
		want = append(want, r)
		if err := x.add(r.k1, r.k2, r.part, r.data); err != nil {
			t.Fatal(err)
		}
	}
	var got []rec
	if err := x.each(func(k1, k2 int64, part byte, data []byte) error {
		got = append(got, rec{k1, k2, part, append([]byte(nil), data...)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if x.chunkCount() < 5 {
		t.Fatalf("only %d chunks with a 200-byte chunk size", x.chunkCount())
	}
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d", len(got), len(want))
	}
	for i := 1; i < len(got); i++ {
		a, b := got[i-1], got[i]
		if a.k1 > b.k1 || (a.k1 == b.k1 && (a.k2 > b.k2 || (a.k2 == b.k2 && a.part >= b.part))) {
			t.Fatalf("record %d is out of order: %v then %v", i, a, b)
		}
	}
	index := map[[3]int64][]byte{}
	for _, r := range want {
		index[[3]int64{r.k1, r.k2, int64(r.part)}] = r.data
	}
	for _, r := range got {
		if !bytes.Equal(index[[3]int64{r.k1, r.k2, int64(r.part)}], r.data) {
			t.Fatalf("record %d/%d/%d changed on disk", r.k1, r.k2, r.part)
		}
	}
	if err := x.close(); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("%d chunk files left behind", len(left))
	}
}

func TestReportExportSorterEmptyAndSingleChunk(t *testing.T) {
	x := newExtSorter(t.TempDir(), 1<<20)
	n := 0
	if err := x.each(func(int64, int64, byte, []byte) error { n++; return nil }); err != nil || n != 0 || x.chunkCount() != 0 {
		t.Fatalf("empty sorter: n=%d chunks=%d err=%v", n, x.chunkCount(), err)
	}
	for _, k := range []int64{3, 1, 2} {
		if err := x.add(k, 0, 0, []byte{byte(k)}); err != nil {
			t.Fatal(err)
		}
	}
	var order []int64
	if err := x.each(func(k1, _ int64, _ byte, _ []byte) error { order = append(order, k1); return nil }); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(order) != "[1 2 3]" || x.chunkCount() != 1 {
		t.Fatalf("order %v, chunks %d", order, x.chunkCount())
	}
	if err := x.close(); err != nil {
		t.Fatal(err)
	}
}

// A failing consumer stops the merge and the error comes back unchanged.
func TestReportExportSorterPropagatesTheConsumerError(t *testing.T) {
	x := newExtSorter(t.TempDir(), 64)
	for k := int64(0); k < 50; k++ {
		if err := x.add(k, 0, 0, bytes.Repeat([]byte{'x'}, 30)); err != nil {
			t.Fatal(err)
		}
	}
	boom := fmt.Errorf("consumer failed")
	calls := 0
	err := x.each(func(int64, int64, byte, []byte) error { calls++; return boom })
	if err != boom || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	if err := x.close(); err != nil {
		t.Fatal(err)
	}
}
