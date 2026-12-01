package sandbox

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/accessaudit"
)

const auditSegmentBytes = 4 << 20
const auditHealthFile = "access-health.json"

var auditSegmentRE = regexp.MustCompile(`^access-([0-9]{20})-[A-Za-z0-9]{26}\.jsonl$`)

type auditHealth struct {
	Producer string `json:"producer"`
	Failures uint64 `json:"failures"`
	ConfigID string `json:"config_id,omitempty"`
}
type auditCursor struct {
	File   string `json:"file,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	auditHealth
}
type AuditPage struct {
	Records []accessaudit.ImportedEvent `json:"records"`
	Cursor  string                      `json:"cursor"`
	Gap     bool                        `json:"gap"`
	More    bool                        `json:"more"`
}
type AuditTasksPage struct {
	Tasks []string `json:"tasks"`
	Next  string   `json:"next,omitempty"`
}

// AuditSpool is proxy-owned, bounded handoff storage. It never stores raw
// queries, headers or bodies. Worker containers cannot mount this directory.
type AuditSpool struct {
	root                       *os.Root
	taskID, producer, configID string
	queue                      chan accessaudit.Event
	done                       chan struct{}
	mu                         sync.RWMutex
	closed                     bool
	failures                   atomic.Uint64
	file                       *os.File
	sequence                   uint64
	size                       int64
}

func OpenAuditSpool(dir, taskID, configID string) (*AuditSpool, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	s := &AuditSpool{root: root, taskID: taskID, configID: configID, producer: rand.Text(), queue: make(chan accessaudit.Event, 1024), done: make(chan struct{})}
	names, err := auditSegments(root)
	if err == nil && len(names) > 0 {
		s.sequence, err = strconv.ParseUint(auditSegmentRE.FindStringSubmatch(names[len(names)-1])[1], 10, 64)
	}
	if err == nil {
		err = s.rotate()
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	s.writeHealth()
	go s.run()
	return s, nil
}

func (s *AuditSpool) Record(e accessaudit.Event) {
	if s == nil {
		return
	}
	u, host, err := accessaudit.RedactURL(e.URL)
	if err != nil || len(e.Method) > 64 || len(e.Outcome) > 64 || len(e.RequestID) > 256 {
		s.failures.Add(1)
		return
	}
	e = accessaudit.Event{Identity: accessaudit.Identity{TaskID: s.taskID}, Source: "docker_egress", URL: u, Host: host, Method: e.Method, Outcome: e.Outcome, Status: e.Status, RequestID: e.RequestID, ObservedAt: time.Now().UTC()}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		s.failures.Add(1)
		return
	}
	select {
	case s.queue <- e:
	default:
		s.failures.Add(1)
	}
}

func (s *AuditSpool) Close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.queue)
	}
	s.mu.Unlock()
	<-s.done
}

func auditSegments(root *os.Root) ([]string, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	var names []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && auditSegmentRE.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names, err
}

func (s *AuditSpool) rotate() error {
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	if s.sequence == ^uint64(0) {
		return errors.New("audit segment sequence exhausted")
	}
	s.sequence++
	name := fmt.Sprintf("access-%020d-%s.jsonl", s.sequence, rand.Text())
	f, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	s.file = f
	s.size = 0
	names, err := auditSegments(s.root)
	if err != nil {
		return err
	}
	for len(names) > 2 {
		if err := s.root.Remove(names[0]); err != nil {
			return err
		}
		names = names[1:]
	}
	return nil
}

func (s *AuditSpool) writeHealth() {
	raw, _ := json.Marshal(auditHealth{Producer: s.producer, ConfigID: s.configID, Failures: s.failures.Load()})
	f, err := s.root.OpenFile(auditHealthFile+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return
	}
	_, err = f.Write(raw)
	_ = f.Close()
	if err == nil {
		_ = s.root.Rename(auditHealthFile+".tmp", auditHealthFile)
	}
}

func (s *AuditSpool) run() {
	defer close(s.done)
	defer s.root.Close()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case e, ok := <-s.queue:
			if !ok {
				s.writeHealth()
				if s.file != nil {
					_ = s.file.Sync()
					_ = s.file.Close()
				}
				return
			}
			raw, err := json.Marshal(e)
			if err == nil {
				raw = append(raw, '\n')
			}
			if err == nil && (s.file == nil || s.size+int64(len(raw)) > auditSegmentBytes) {
				err = s.rotate()
			}
			if err == nil {
				var n int
				n, err = s.file.Write(raw)
				s.size += int64(n)
				if n != len(raw) && err == nil {
					err = io.ErrShortWrite
				}
			}
			if err != nil {
				s.failures.Add(1)
			}
		case <-tick.C:
			s.writeHealth()
		}
	}
}

// ReadTaskAudit opens files through a task-confined os.Root, so even a malicious
// proxy file/symlink cannot make the privileged runner read another task or host.
func (b *DockerBackend) ReadTaskAudit(ctx context.Context, taskID, rawCursor string) (AuditPage, error) {
	page := AuditPage{Records: []accessaudit.ImportedEvent{}}
	if err := ValidateTaskID(taskID); err != nil {
		return page, err
	}
	var cursor auditCursor
	if len(rawCursor) > 256 || (rawCursor != "" && json.Unmarshal([]byte(rawCursor), &cursor) != nil) || cursor.Offset < 0 || cursor.Offset > auditSegmentBytes || (cursor.File != "" && !auditSegmentRE.MatchString(cursor.File)) {
		return page, fmt.Errorf("%w: invalid audit cursor", ErrBadRequest)
	}
	base, err := os.OpenRoot(b.cfg.AuditRoot)
	if err != nil {
		return page, err
	}
	defer base.Close()
	info, err := base.Lstat(taskID)
	if err != nil {
		return page, err
	}
	if !info.IsDir() {
		return page, errors.New("invalid task audit directory")
	}
	root, err := base.OpenRoot(taskID)
	if err != nil {
		return page, err
	}
	defer root.Close()
	names, err := auditSegments(root)
	if err != nil {
		return page, err
	}
	index := 0
	if cursor.File != "" {
		index = sort.SearchStrings(names, cursor.File)
		if index >= len(names) || names[index] != cursor.File {
			page.Gap = true
			index = 0
			cursor.File = ""
			cursor.Offset = 0
		}
	}
	if len(names) == 0 {
		return page, fmt.Errorf("%w: task audit not ready", ErrNotFound)
	}
	if rawCursor == "" {
		first, _ := strconv.ParseUint(auditSegmentRE.FindStringSubmatch(names[0])[1], 10, 64)
		if first > 1 {
			page.Gap = true
		} // producer rotated before the first collection
	}
	if f, err := root.Open(auditHealthFile); err == nil {
		var health auditHealth
		if json.NewDecoder(io.LimitReader(f, 4096)).Decode(&health) == nil && len(health.Producer) == 26 {
			if cursor.Producer != "" && (health.Producer != cursor.Producer || health.Failures > cursor.Failures) {
				page.Gap = true
			}
			if cursor.Producer == "" && health.Failures > 0 {
				page.Gap = true
			}
			health.ConfigID = ""
			cursor.auditHealth = health
		}
		f.Close()
	}
	readBytes := 0
	for ; index < len(names); index++ {
		if err := ctx.Err(); err != nil {
			return page, err
		}
		name := names[index]
		if cursor.File != name {
			cursor.File = name
			cursor.Offset = 0
		}
		f, err := root.Open(name)
		if err != nil {
			return page, err
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > auditSegmentBytes {
			f.Close()
			return page, errors.New("invalid audit segment")
		}
		if cursor.Offset > info.Size() {
			page.Gap = true
			cursor.Offset = 0
		}
		_, err = f.Seek(cursor.Offset, io.SeekStart)
		if err != nil {
			f.Close()
			return page, err
		}
		reader := bufio.NewReader(f)
		for len(page.Records) < 200 && readBytes < 2<<20 {
			if err := ctx.Err(); err != nil {
				f.Close()
				return page, err
			}
			line, err := reader.ReadBytes('\n')
			readBytes += len(line)
			if err != nil {
				if !errors.Is(err, io.EOF) {
					f.Close()
					return page, err
				}
				// Leave an incomplete write in the active file for the next poll.
				if len(line) > 0 && index < len(names)-1 {
					cursor.Offset += int64(len(line))
					page.Gap = true
				}
				break
			}
			cursor.Offset += int64(len(line))
			var e accessaudit.Event
			if len(line) > 32<<10 || json.Unmarshal(line, &e) != nil || e.ObservedAt.IsZero() {
				page.Gap = true
				continue
			}
			u, host, err := accessaudit.RedactURL(e.URL)
			if err != nil {
				page.Gap = true
				continue
			}
			e.ID = 0
			e.Identity = accessaudit.Identity{TaskID: taskID}
			e.Source = "docker_egress"
			e.Tool = ""
			e.URL = u
			e.Host = host
			page.Records = append(page.Records, accessaudit.ImportedEvent{Key: fmt.Sprintf("%s:%d", name, cursor.Offset), Event: e})
		}
		f.Close()
		if len(page.Records) >= 200 || readBytes >= 2<<20 {
			page.More = true
			break
		}
	}
	raw, _ := json.Marshal(cursor)
	page.Cursor = string(raw)
	return page, nil
}

func (b *DockerBackend) AuditTasks(ctx context.Context, after string) (AuditTasksPage, error) {
	page := AuditTasksPage{Tasks: []string{}}
	if after != "" {
		if err := ValidateTaskID(after); err != nil {
			return page, err
		}
	}
	root, err := os.OpenRoot(b.cfg.AuditRoot)
	if os.IsNotExist(err) {
		return page, nil
	}
	if err != nil {
		return page, err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return page, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return page, err
	}
	var names []string
	for _, entry := range entries {
		if ctx.Err() != nil {
			return page, ctx.Err()
		}
		name := entry.Name()
		if entry.IsDir() && name > after && ValidateTaskID(name) == nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for i, name := range names {
		if ctx.Err() != nil {
			return page, ctx.Err()
		}
		// Pre-upgrade directories contain connection logs only, not URL evidence.
		taskRoot, err := root.OpenRoot(name)
		if err != nil {
			return page, err
		}
		segments, err := auditSegments(taskRoot)
		taskRoot.Close()
		if err != nil {
			return page, err
		}
		if len(segments) > 0 {
			page.Tasks = append(page.Tasks, name)
		}
		if len(page.Tasks) == 32 {
			if i < len(names)-1 {
				page.Next = name
			}
			break
		}
	}
	return page, nil
}
