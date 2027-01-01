package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// LogLine is one captured backend log entry exposed by the /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"` // server_logs.id; 0 for pre-persistence entries
	TS    string `json:"ts"`
	Level string `json:"level"` // info | warn | error
	Tag   string `json:"tag"`   // the leading [tag] (pg / planner / activity / …), if any
	Text  string `json:"text"`
}

// Keep the first sequence numbers available for history, even when startup
// logs arrive before the database is ready. Published cursors never move.
const logRestoreLimit = 100

// Bound each log query independently, including time waiting for a connection.
const logDatabaseTimeout = 5 * time.Second

type logRenameOp struct {
	from, to string
}

func logLineFromDB(row *db.DBLog) LogLine {
	return LogLine{
		DBID:  row.ID,
		TS:    row.CreatedAt.Format(time.RFC3339),
		Level: row.Level,
		Tag:   row.Tag,
		Text:  maskURLCredentials(row.Text), // Older rows may predate masking.
	}
}

// logSinkT tees the standard logger into an in-memory ring buffer and fans new
// lines out to SSE subscribers, so the UI can show a live backend log stream.
// It still passes everything through to stderr (the terminal keeps working).
type logSinkT struct {
	mu    sync.Mutex
	ring  []LogLine // Contiguous sequences ending at seq, including restored history.
	first int       // Oldest slot. Zero until the ring is full and starts wrapping.
	cap   int
	seq   int64
	subs  map[chan struct{}]struct{}
	out   io.Writer // passthrough (stderr)

	fileMu          sync.Mutex
	filePath        string
	file            *os.File
	fileSize        int64
	fileMax         int64
	fileBackups     int
	renameFile      func(from, to string) error                     // test hook
	openFile        func(name string, fresh bool) (*os.File, error) // test hook
	removeFile      func(string) error                              // test hook
	pendingCleanup  string                                          // only the oldest backup of a committed rotation
	pendingRollback []logRenameOp
	fileLimited     bool
	rotateBlocked   bool

	dbOnce sync.Once
	dbCh   chan LogLine // buffered async channel; nil until SetDB is called
}

var logSink = &logSinkT{cap: 3000, out: os.Stderr}

// StartLogCapture redirects the standard log package through the in-memory sink
// (still writing to stderr). Call once at startup, as early as possible.
func StartLogCapture() {
	logSink.openLogFile(os.Getenv("ARTEX_LOG_FILE"))
	log.SetOutput(logSink)
}

var logStagingMarker = regexp.MustCompile("(?i)\\.rotate-")

// Check before opening the active file, since opening can fill a gap. Look
// up the configured spelling so the filesystem decides whether names alias.
func logRotationBlocked(path string, backupLimit int) (bool, error) {
	gap := false
	for i := 0; i <= backupLimit; i++ {
		name := path
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		if _, err := os.Lstat(name); os.IsNotExist(err) {
			gap = true
		} else if err != nil || gap {
			return true, err
		}
	}

	// Use only the suffix from the directory entry. The configured path
	// must resolve to a marker on this filesystem, whose case and Unicode
	// normalization rules may differ from Go string comparisons.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return true, err
	}
	for _, entry := range entries {
		name := entry.Name()
		for _, marker := range logStagingMarker.FindAllStringIndex(name, -1) {
			if _, err := os.Lstat(path + ".rotate-" + name[marker[1]:]); !os.IsNotExist(err) {
				return true, err
			}
		}
	}
	return false, nil
}

// Recreating a missing active log can erase the only evidence of an
// interrupted rotation. Leave a marker in the .rotate-* set first, so
// subsequent restarts still require operator recovery.
func preserveLogRotationBlock(path string) error {
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(path+".rotate-blocked", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

// openLogFile mirrors captured lines to a durable local file so redeploying the
// container does not discard operational logs kept outside Docker. Rotation
// keeps the current file plus up to five backups under fileMax each.
func (s *logSinkT) openLogFile(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		_, _ = io.WriteString(os.Stderr, "[logsink] log file dir: "+err.Error()+"\n")
		return
	}
	backupLimit := s.fileBackups
	if backupLimit <= 0 {
		backupLimit = 5
	}
	blocked, readErr := logRotationBlocked(path, backupLimit)
	if readErr != nil {
		_, _ = io.WriteString(os.Stderr, "[logsink] log rotation check: "+readErr.Error()+"\n")
	}
	if blocked {
		if err := preserveLogRotationBlock(path); err != nil {
			_, _ = io.WriteString(os.Stderr, "[logsink] cannot preserve incomplete rotation; file mirror disabled: "+err.Error()+"\n")
			return
		}
	}
	if s.openFile == nil {
		s.openFile = openLogMirror
	}
	f, err := s.openFile(path, false)
	if err != nil {
		_, _ = io.WriteString(os.Stderr, "[logsink] log file open: "+err.Error()+"\n")
		return
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		_, _ = io.WriteString(os.Stderr, "[logsink] log file stat: "+err.Error()+"\n")
		return
	}
	s.fileMu.Lock()
	s.filePath, s.file, s.fileSize = path, f, st.Size()
	s.rotateBlocked = blocked
	if s.fileMax <= 0 {
		s.fileMax = 50 << 20
	}
	if s.removeFile == nil {
		s.removeFile = os.Remove
	}
	s.fileBackups = backupLimit
	s.fileMu.Unlock()
	if blocked {
		_, _ = io.WriteString(os.Stderr, "[logsink] incomplete log rotation state found; rotation disabled\n")
	}
}

func (s *logSinkT) renamePath(from, to string) error {
	if s.renameFile != nil {
		return s.renameFile(from, to)
	}
	return os.Rename(from, to)
}

// Only retry removal for a rotation we committed in this process. Staging
// files found at startup could still be needed to restore an older backup.
func (s *logSinkT) cleanupStagedLocked(path string) {
	if err := s.removeFile(path); err != nil && !os.IsNotExist(err) {
		if s.pendingCleanup == "" {
			_, _ = io.WriteString(os.Stderr, "[logsink] log file rotate cleanup: "+err.Error()+"\n")
		}
		s.pendingCleanup = path
		return
	}
	s.pendingCleanup = ""
}

func (s *logSinkT) rollbackPendingLocked() {
	for len(s.pendingRollback) > 0 {
		op := s.pendingRollback[0]
		if err := s.renamePath(op.from, op.to); err != nil {
			_, _ = io.WriteString(os.Stderr, "[logsink] log file rotate rollback stopped: "+err.Error()+"\n")
			return
		}
		s.pendingRollback = s.pendingRollback[1:]
	}
}

func (s *logSinkT) writeLogFile(text string) {
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	if s.file == nil {
		return
	}
	if s.pendingCleanup != "" {
		s.cleanupStagedLocked(s.pendingCleanup)
	}
	if len(s.pendingRollback) > 0 {
		s.rollbackPendingLocked()
	}

	// A line too large for an empty file must not evict any backup.
	size := int64(len(text))
	if size <= s.fileMax && s.fileSize > s.fileMax-size &&
		!s.rotateBlocked && s.pendingCleanup == "" && len(s.pendingRollback) == 0 {
		s.rotateLogFileLocked()
	}
	// Rotation may be blocked or have failed. Skip just the file copy of
	// this line rather than growing the open file without bound.
	if s.fileSize > s.fileMax-size {
		if !s.fileLimited {
			_, _ = io.WriteString(os.Stderr, "[logsink] file size limit reached, skipping file copies that do not fit\n")
			s.fileLimited = true
		}
		return
	}
	n, err := s.file.WriteString(text)
	s.fileSize += int64(n) // A short write can return both bytes and an error.
	if err != nil {
		_, _ = io.WriteString(os.Stderr, "[logsink] log file write: "+err.Error()+"\n")
		return
	}
	s.fileLimited = false
}

// Keep the current descriptor open until the new file exists. If rollback
// stalls, finish the reverse renames before permitting another rotation.
func (s *logSinkT) rotateLogFileLocked() {
	var ops []logRenameOp
	stagedOldest := ""
	rotateFailed := false
	startRollback := func() {
		s.pendingRollback = make([]logRenameOp, 0, len(ops))
		for i := len(ops) - 1; i >= 0; i-- {
			s.pendingRollback = append(s.pendingRollback, logRenameOp{from: ops[i].to, to: ops[i].from})
		}
		s.rollbackPendingLocked()
	}
	oldest := fmt.Sprintf("%s.%d", s.filePath, s.fileBackups)
	if _, err := os.Stat(oldest); err == nil {
		stagedOldest = fmt.Sprintf("%s.rotate-%d", s.filePath, time.Now().UnixNano())
		if err := s.renamePath(oldest, stagedOldest); err != nil {
			rotateFailed = true
		} else {
			ops = append(ops, logRenameOp{oldest, stagedOldest})
		}
	} else if !os.IsNotExist(err) {
		rotateFailed = true
	}
	if !rotateFailed {
		for i := s.fileBackups - 1; i >= 1; i-- {
			from := fmt.Sprintf("%s.%d", s.filePath, i)
			to := fmt.Sprintf("%s.%d", s.filePath, i+1)
			if _, err := os.Stat(from); err != nil {
				if os.IsNotExist(err) {
					continue
				}
				rotateFailed = true
				break
			}
			if err := s.renamePath(from, to); err != nil {
				rotateFailed = true
				break
			}
			ops = append(ops, logRenameOp{from, to})
		}
	}
	if !rotateFailed {
		if err := s.renamePath(s.filePath, s.filePath+".1"); err != nil {
			rotateFailed = true
		} else {
			ops = append(ops, logRenameOp{s.filePath, s.filePath + ".1"})
		}
	}
	if rotateFailed {
		startRollback()
		_, _ = io.WriteString(os.Stderr, "[logsink] log file rotate failed; keeping current file\n")
		return
	}
	f, err := s.openFile(s.filePath, true)
	if err != nil {
		startRollback()
		_, _ = io.WriteString(os.Stderr, "[logsink] log file rotate: "+err.Error()+"\n")
		return
	}
	_ = s.file.Close()
	s.file, s.fileSize = f, 0
	if stagedOldest != "" {
		s.cleanupStagedLocked(stagedOldest)
	}
}

// SetDB wires a postgres DB into the sink once (idempotent). It:
//  1. Restores the last 100 log rows from DB into the ring so the /logs page
//     shows history immediately after restart.
//  2. Starts an async writer for subsequent lines until ctx is canceled.
func (s *logSinkT) SetDB(ctx context.Context, pg *db.DB) {
	if pg == nil || ctx.Err() != nil {
		return
	}
	s.dbOnce.Do(func() {
		ch := make(chan LogLine, 2000)
		s.mu.Lock()
		s.dbCh = ch
		s.mu.Unlock()

		readCtx, cancel := context.WithTimeout(ctx, logDatabaseTimeout)
		logs, err := pg.RecentLogsContext(readCtx, logRestoreLimit)
		cancel()
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(s.out, "[logsink] db restore: %s\n", logFailureReason(err))
		} else if len(logs) > 0 {
			restored := make([]LogLine, len(logs))
			for i, row := range logs {
				restored[i] = logLineFromDB(row)
				restored[i].Seq = int64(logRestoreLimit - len(logs) + i + 1)
			}
			s.mu.Lock()
			s.seq = max(s.seq, logRestoreLimit)
			// Only a ring that has not wrapped can have room for older rows.
			if n := min(len(restored), s.cap-len(s.ring)); n > 0 {
				ring := make([]LogLine, n, s.cap)
				copy(ring, restored[len(restored)-n:])
				s.ring = append(ring, s.ring...)
			}
			s.mu.Unlock()
		}

		go s.persistLogs(ctx, pg, ch)
	})
}

// Database errors can quote row contents. Only report a fixed reason and the
// live cursor to stderr, bypassing the logger to avoid a recursive write.
func logFailureReason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "failed"
}

func (s *logSinkT) persistLogs(ctx context.Context, pg *db.DB, ch <-chan LogLine) {
	defer func() {
		s.mu.Lock()
		s.dbCh = nil // stop retaining lines after the writer exits
		s.mu.Unlock()
	}()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case line, ok := <-ch:
			if !ok {
				return
			}
			writeCtx, cancel := context.WithTimeout(ctx, logDatabaseTimeout)
			id, err := pg.InsertLogContext(writeCtx, line.Level, line.Tag, line.Text)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				// A timeout may follow a commit. Retrying could duplicate the row.
				fmt.Fprintf(s.out, "[logsink] db write: %s seq=%d\n", logFailureReason(err), line.Seq)
				continue
			}
			s.stampDBID(line.Seq, id)
		}
	}
}

// slot maps a logical offset from the oldest line to its backing slot.
// The caller holds mu and supplies an offset in [0, len(s.ring)).
func (s *logSinkT) slot(offset int) int {
	i := s.first + offset
	if i >= len(s.ring) {
		i -= len(s.ring)
	}
	return i
}

// stampDBID makes persisted lines usable as pagination cursors. A slow insert
// can finish after its line has already fallen out of the ring.
func (s *logSinkT) stampDBID(seq, id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) == 0 || seq < s.ring[s.first].Seq || seq > s.seq {
		return
	}
	i := s.slot(int(seq - s.ring[s.first].Seq))
	s.ring[i].DBID = id
}

// urlCredentials matches scheme://user:password@ up to the last @ of the
// authority.
var urlCredentials = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@?#]*):[^/\s?#]*@`)

// maskURLCredentials replaces the password of every scheme://user:password@ in
// text. It is a second line of defence for the log sink, which /api/logs
// serves: a log call should not format a secret in the first place.
func maskURLCredentials(text string) string {
	if !strings.Contains(text, "://") {
		return text
	}
	return urlCredentials.ReplaceAllString(text, "${1}:xxxxx@")
}

// Write implements io.Writer for the log package: one call per log.Printf line.
func (s *logSinkT) Write(p []byte) (int, error) {
	text := maskURLCredentials(string(p))
	_, _ = io.WriteString(s.out, text) // keep the terminal output
	s.writeLogFile(text)
	line := strings.TrimRight(text, "\n")
	if strings.TrimSpace(line) != "" {
		s.add(parseLog(line))
	}
	return len(p), nil
}

func (s *logSinkT) add(l LogLine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq = max(s.seq, logRestoreLimit) + 1
	l.Seq = s.seq
	if len(s.ring) < s.cap {
		if s.ring == nil {
			s.ring = make([]LogLine, 0, s.cap)
		}
		s.ring = append(s.ring, l)
	} else if s.cap > 0 {
		s.ring[s.first] = l
		s.first++
		if s.first == s.cap {
			s.first = 0
		}
	}
	// One pending wake-up covers all lines added before the next snapshot.
	// Keep sends under mu so they cannot race with unsubscribe closing a channel.
	for sub := range s.subs {
		select {
		case sub <- struct{}{}:
		default:
		}
	}
	// Enqueue under the same lock so concurrent writers preserve sequence
	// order. A nil or full queue never blocks the live stream.
	select {
	case s.dbCh <- l:
	default:
	}
}

// recent returns ring lines with Seq > since (capped to limit), and the latest seq.
func (s *logSinkT) recent(since int64, limit int) (lines []LogLine, cursor int64) {
	return s.readWindow(since, limit, 0)
}

// readWindow selects the last tail unread lines, then copies at most batch
// from the start of that window. Zero disables either bound. The cursor is
// the ring head, which can be ahead of the last line in a partial batch.
func (s *logSinkT) readWindow(since int64, tail, batch int) (lines []LogLine, cursor int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) == 0 || since >= s.seq {
		return nil, s.seq
	}
	start := 0
	if first := s.ring[s.first].Seq; since >= first {
		start = int(since-first) + 1
	}
	if tail > 0 {
		start = max(start, len(s.ring)-tail)
	}
	count := len(s.ring) - start
	if batch > 0 {
		count = min(count, batch)
	}
	// Copy at most two spans to keep the result independent of future writes.
	lines = make([]LogLine, count)
	n := copy(lines, s.ring[s.slot(start):])
	copy(lines[n:], s.ring)
	return lines, s.seq
}

func (s *logSinkT) subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	if s.subs == nil {
		s.subs = make(map[chan struct{}]struct{})
	}
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			s.mu.Unlock()
			close(ch)
		})
	}
}

// parseLog pulls a level + [tag] out of a standard-logger line; the timestamp is
// the capture time (RFC3339). Lines written by the slog text handler carry the level
// word right after the LstdFlags timestamp ("WARN [traffic] ..."): that word is the
// level, and the tag after it is the tag. Lines without a level word keep the
// keyword guess and the leading-tag rule.
func parseLog(line string) LogLine {
	msg := line
	// strip the "2006/01/02 15:04:05" LstdFlags prefix if present
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	if word, rest, ok := strings.Cut(msg, " "); ok {
		if level := slogLevel(word); level != "" {
			tag, text := splitTag(rest)
			return LogLine{TS: time.Now().Format(time.RFC3339), Level: level, Tag: tag, Text: text}
		}
	}
	tag, _ := splitTag(msg)
	return LogLine{TS: time.Now().Format(time.RFC3339), Level: levelOf(msg), Tag: tag, Text: msg}
}

// slogLevel maps the slog level word to the sink's level, "" when word is not one.
func slogLevel(word string) string {
	switch word {
	case "DEBUG", "INFO":
		return "info"
	case "WARN":
		return "warn"
	case "ERROR":
		return "error"
	}
	return ""
}

// splitTag returns the leading [tag] of msg and the text after it.
func splitTag(msg string) (tag, text string) {
	if strings.HasPrefix(msg, "[") {
		if i := strings.IndexByte(msg, ']'); i > 1 {
			return msg[1:i], strings.TrimSpace(msg[i+1:])
		}
	}
	return "", msg
}

func levelOf(msg string) string {
	low := strings.ToLower(msg)
	for _, k := range []string{"fatal", "panic", "error", "err:", "failed", "dropped", "refused", "✕", "unreachable"} {
		if strings.Contains(low, k) {
			return "error"
		}
	}
	for _, k := range []string{"warn", "disabled", "disable", "skip", "stopped", "⚠", "retry"} {
		if strings.Contains(low, k) {
			return "warn"
		}
	}
	return "info"
}
