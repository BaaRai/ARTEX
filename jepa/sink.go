package jepa

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sinkQueue      = 1024      // transitions waiting for the writer
	maxArchiveFile = 256 << 20 // bytes of one day of archive
)

// Transition is one line of the archive the trainer reads: what a cell
// showed, the request sent, what it answered. It is made of an Observation,
// an Action and descriptors only, so no URL, header value, cookie, token,
// password or body text is ever written.
type Transition struct {
	V        int         `json:"v"`
	TS       int64       `json:"ts"`
	Task     int64       `json:"task_id"`
	Host     string      `json:"host"`
	Exchange string      `json:"exchange_id"`
	Obs      Observation `json:"obs"`
	Act      Action      `json:"act"`
	Next     Observation `json:"next"`
	Creds    Credentials `json:"credentials"`
	Blocked  bool        `json:"blocked"`
	Noop     bool        `json:"noop"`
}

// sink appends transitions to one file a day in its directory. The caller
// never waits for the disk: with a full queue a transition is dropped and
// counted.
type sink struct {
	root    *os.Root
	ch      chan Transition
	wg      sync.WaitGroup
	written atomic.Int64
	dropped atomic.Int64
	now     func() time.Time
}

func newSink(root *os.Root, now func() time.Time) *sink {
	s := &sink{root: root, ch: make(chan Transition, sinkQueue), now: now}
	s.wg.Add(1)
	go s.run()
	return s
}

func (s *sink) offer(t Transition) {
	select {
	case s.ch <- t:
	default:
		s.dropped.Add(1)
	}
}

// close writes what is queued and closes the file. No offer may follow.
func (s *sink) close() {
	close(s.ch)
	s.wg.Wait()
}

func (s *sink) run() {
	defer s.wg.Done()
	var (
		f    *os.File
		day  string
		size int64
	)
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	for t := range s.ch {
		line, err := json.Marshal(t)
		if err != nil {
			s.dropped.Add(1)
			continue
		}
		line = append(line, '\n')
		if d := s.now().UTC().Format("20060102"); d != day || f == nil {
			if f != nil {
				f.Close()
			}
			day = d
			if f, size, err = openArchive(s.root, "transitions-"+d+".jsonl"); err != nil {
				f = nil
			}
		}
		if f == nil || size+int64(len(line)) > maxArchiveFile {
			s.dropped.Add(1)
			continue
		}
		n, err := f.Write(line)
		size += int64(n)
		if err != nil {
			s.dropped.Add(1)
			continue
		}
		s.written.Add(1)
	}
}

// openArchive opens name in root for appending, readable by its owner only,
// and returns its size. A new file is created exclusively. An existing one
// must be a regular file that the server's uid owns under a single name
// (checkArchiveFile), and still the same file once opened: a link planted
// under that name is refused instead of followed, and so is a file that has
// a second name elsewhere, as an archive restored onto a reused volume can.
func openArchive(root *os.Root, name string) (*os.File, int64, error) {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		return f, 0, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return nil, 0, err
	}
	before, err := root.Lstat(name)
	if err != nil {
		return nil, 0, err
	}
	if err := checkArchiveFile(before); err != nil {
		return nil, 0, fmt.Errorf("jepa: %s is %w", name, err)
	}
	if f, err = root.OpenFile(name, os.O_WRONLY|os.O_APPEND, 0); err != nil {
		return nil, 0, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, 0, fmt.Errorf("jepa: %s changed while it was opened", name)
	}
	// Again on the opened file: a second name may have appeared since the first look.
	if err := checkArchiveFile(after); err != nil {
		f.Close()
		return nil, 0, fmt.Errorf("jepa: %s is %w", name, err)
	}
	if after.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return nil, 0, err
		}
	}
	return f, after.Size(), nil
}
