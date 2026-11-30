package server

import (
	"bufio"
	"container/heap"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
)

// extSorter orders records by (k1, k2, part) with an external merge: records collect in memory up
// to a fixed chunk size, each full chunk is sorted and written to its own file, and each merges the
// chunks back in key order. No more than one chunk of records is held in memory, whatever the
// number of records. A record is opaque bytes.
//
// Chunk files are created in dir with mode 0600 and O_EXCL. close removes them.
type extSorter struct {
	dir        string
	id         uint64
	chunkBytes int

	recs   []sortRec
	size   int
	chunks []string
}

type sortRec struct {
	k1, k2 int64
	part   byte
	data   []byte
}

func (a sortRec) less(b sortRec) bool {
	if a.k1 != b.k1 {
		return a.k1 < b.k1
	}
	if a.k2 != b.k2 {
		return a.k2 < b.k2
	}
	return a.part < b.part
}

const sortRecHeader = 8 + 8 + 1 + 4

// sorterSeq makes the chunk names of two sorters in one directory differ.
var sorterSeq atomic.Uint64

func newExtSorter(dir string, chunkBytes int) *extSorter {
	if chunkBytes < 1 {
		chunkBytes = 1
	}
	return &extSorter{dir: dir, id: sorterSeq.Add(1), chunkBytes: chunkBytes}
}

// add stores a copy of data. A full chunk is written to disk before add returns.
func (x *extSorter) add(k1, k2 int64, part byte, data []byte) error {
	x.recs = append(x.recs, sortRec{k1: k1, k2: k2, part: part, data: append([]byte(nil), data...)})
	x.size += len(data) + sortRecHeader
	if x.size >= x.chunkBytes {
		return x.flush()
	}
	return nil
}

// chunkCount is the number of chunk files written so far.
func (x *extSorter) chunkCount() int { return len(x.chunks) }

func (x *extSorter) flush() (err error) {
	if len(x.recs) == 0 {
		return nil
	}
	sort.Slice(x.recs, func(i, j int) bool { return x.recs[i].less(x.recs[j]) })
	path := filepath.Join(x.dir, fmt.Sprintf("sort-%d-%d.chunk", x.id, len(x.chunks)))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create a sort chunk: %w", err)
	}
	// A chunk that is not fully written is not a chunk: it is removed with the others by close.
	x.chunks = append(x.chunks, path)
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close a sort chunk: %w", cerr)
		}
	}()
	bw := bufio.NewWriterSize(f, 1<<16)
	var hdr [sortRecHeader]byte
	for _, r := range x.recs {
		binary.BigEndian.PutUint64(hdr[0:], uint64(r.k1))
		binary.BigEndian.PutUint64(hdr[8:], uint64(r.k2))
		hdr[16] = r.part
		binary.BigEndian.PutUint32(hdr[17:], uint32(len(r.data)))
		if _, err := bw.Write(hdr[:]); err != nil {
			return fmt.Errorf("write a sort chunk: %w", err)
		}
		if _, err := bw.Write(r.data); err != nil {
			return fmt.Errorf("write a sort chunk: %w", err)
		}
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("write a sort chunk: %w", err)
	}
	x.recs, x.size = nil, 0
	return nil
}

// each calls fn for every record in key order. data is valid only during the call. An error of fn
// stops the merge and is returned unchanged.
func (x *extSorter) each(fn func(k1, k2 int64, part byte, data []byte) error) error {
	if err := x.flush(); err != nil {
		return err
	}
	var h mergeHeap
	var open []*os.File
	defer func() {
		for _, f := range open {
			f.Close()
		}
	}()
	for i, path := range x.chunks {
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("open a sort chunk: %w", err)
		}
		open = append(open, f)
		c := &chunkReader{r: bufio.NewReaderSize(f, 1<<16), index: i}
		ok, err := c.next()
		if err != nil {
			return err
		}
		if ok {
			h = append(h, c)
		}
	}
	heap.Init(&h)
	for len(h) > 0 {
		c := h[0]
		if err := fn(c.cur.k1, c.cur.k2, c.cur.part, c.cur.data); err != nil {
			return err
		}
		ok, err := c.next()
		if err != nil {
			return err
		}
		if ok {
			heap.Fix(&h, 0)
		} else {
			heap.Pop(&h)
		}
	}
	return nil
}

// close removes the chunk files.
func (x *extSorter) close() error {
	var errs []error
	for _, path := range x.chunks {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove a sort chunk: %w", err))
		}
	}
	x.chunks, x.recs, x.size = nil, nil, 0
	return errors.Join(errs...)
}

type chunkReader struct {
	r     *bufio.Reader
	index int
	cur   sortRec
	buf   []byte
}

// next reads the next record into cur; false at the end of the chunk.
func (c *chunkReader) next() (bool, error) {
	var hdr [sortRecHeader]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, fmt.Errorf("read a sort chunk: %w", err)
	}
	n := int(binary.BigEndian.Uint32(hdr[17:]))
	if cap(c.buf) < n {
		c.buf = make([]byte, n)
	}
	c.buf = c.buf[:n]
	if _, err := io.ReadFull(c.r, c.buf); err != nil {
		return false, fmt.Errorf("read a sort chunk: %w", err)
	}
	c.cur = sortRec{k1: int64(binary.BigEndian.Uint64(hdr[0:])), k2: int64(binary.BigEndian.Uint64(hdr[8:])), part: hdr[16], data: c.buf}
	return true, nil
}

type mergeHeap []*chunkReader

func (h mergeHeap) Len() int { return len(h) }
func (h mergeHeap) Less(i, j int) bool {
	if h[i].cur.less(h[j].cur) {
		return true
	}
	if h[j].cur.less(h[i].cur) {
		return false
	}
	return h[i].index < h[j].index
}
func (h mergeHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *mergeHeap) Push(x any)   { *h = append(*h, x.(*chunkReader)) }
func (h *mergeHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}
