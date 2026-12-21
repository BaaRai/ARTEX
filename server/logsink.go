package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// logGeneration identifies this process's sequence space. Sequence ids restart
// low on every start, so event ids carry the generation and a Last-Event-ID
// from an earlier process is not mistaken for a position in this one.
var logGeneration = strconv.FormatInt(time.Now().UnixNano(), 36)

// logEventID is the SSE id of one line: generation plus sequence.
func logEventID(seq int64) string { return logGeneration + "-" + strconv.FormatInt(seq, 10) }

// logResumeCursor returns the position to replay the log from: an explicit
// positive ?since= wins, else EventSource's Last-Event-ID (sent on reconnect).
// A header id from another process generation resets to zero. since=0 (the
// shipped logs page) falls through to the header, so a reconnect still resumes
// instead of replaying the whole ring.
func logResumeCursor(since, lastEventID string) int64 {
	if v := strings.TrimSpace(since); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return 0
		}
		if n > 0 {
			return n
		}
	}
	id := strings.TrimSpace(lastEventID)
	if gen, num, ok := strings.Cut(id, "-"); ok {
		if gen != logGeneration {
			return 0 // another process's sequence space
		}
		id = num
	}
	if n, err := strconv.ParseInt(id, 10, 64); err == nil && n > 0 {
		return n
	}
	return 0
}

// LogLine is one captured backend log entry exposed by the /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"` // server_logs.id; 0 for pre-persistence entries
	TS    string `json:"ts"`
	Level string `json:"level"` // info | warn | error
	Tag   string `json:"tag"`   // the leading [tag] (pg / planner / activity / …), if any
	Text  string `json:"text"`
	// Correlation ids parsed from the line itself (live ring only: the persisted
	// server_logs row keeps level/tag/text).
	TaskID    string `json:"task_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	TraceID   string `json:"trace_id,omitempty"`
}

// Keep the first sequence numbers available for history, even when startup
// logs arrive before the database is ready. Published cursors never move.
const logRestoreLimit = 100

// Bound each log query independently, including time waiting for a connection.
const logDatabaseTimeout = 5 * time.Second

func logLineFromDB(row *db.DBLog) LogLine {
	text := maskURLCredentials(row.Text) // Older rows may predate masking.
	l := LogLine{
		DBID:  row.ID,
		TS:    row.CreatedAt.Format(time.RFC3339),
		Level: row.Level,
		Tag:   row.Tag,
		Text:  text,
	}
	// The persisted row has no id columns and stores the leading [tag] separately,
	// so reconstruct it before re-parsing correlation ids: a restored or paged line
	// must match the same task filter as a live one.
	corrText := text
	if row.Tag != "" {
		corrText = "[" + row.Tag + "] " + text
	}
	l.TaskID, l.SessionID, l.TraceID = correlationIDs(corrText)
	return l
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
	// Loss accounting: lines dropped because the persistence queue or a
	// subscriber buffer was full. Reported by /api/logs instead of vanishing.
	dropQueue int64
	dropSubs  int64

	dbOnce sync.Once
	dbCh   chan LogLine // buffered async channel; nil until SetDB is called
}

var logSink = &logSinkT{cap: 3000, out: os.Stderr}

// StartLogCapture redirects the standard log package through the in-memory sink
// (still writing to stderr). Call once at startup, as early as possible.
func StartLogCapture() { log.SetOutput(logSink) }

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
	// A full buffer only coalesces wake-ups: the lines stay in the ring and the
	// stream catches up from it, so nothing is counted as dropped here.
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
		if s.dbCh != nil {
			s.dropQueue++
		}
	}
}

// drops returns the lines lost to a full persistence queue or a slow
// subscriber, so the API can report the loss instead of hiding it.
func (s *logSinkT) drops() (queue, subscribers int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropQueue, s.dropSubs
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

// recentFiltered returns ring lines with Seq > since that match f, at most
// limit (0 = every match), and the cursor to resume from: the ring's latest
// seq when the whole span was examined, otherwise the seq just before the
// first unexamined line. Filtered-out lines never advance the caller past a
// matching one.
func (s *logSinkT) recentFiltered(since int64, limit int, f logFilter) (lines []LogLine, cursor int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) == 0 || since >= s.seq {
		return nil, s.seq
	}
	start := 0
	if first := s.ring[s.first].Seq; since >= first {
		start = int(since-first) + 1
	}
	cursor = s.seq
	for i := start; i < len(s.ring); i++ {
		l := s.ring[s.slot(i)]
		if limit > 0 && len(lines) >= limit {
			cursor = l.Seq - 1 // resume exactly at this unexamined line
			break
		}
		if f.matches(l) {
			lines = append(lines, l)
		}
	}
	return lines, cursor
}

// recentWithGap reads the ring window (filtered when !f.empty()) and checks
// whether since predates the ring under the same lock, so a line included in
// the returned window can never be simultaneously reported as lost.
func (s *logSinkT) recentWithGap(since int64, tail, batch int, f logFilter) (lines []LogLine, cursor int64, gap LogLine, hasGap bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) == 0 {
		return nil, s.seq, LogLine{}, false
	}
	first := s.ring[s.first].Seq
	if since > 0 && since < first-1 {
		missed := first - since - 1
		s.dropSubs += missed
		gap = LogLine{
			Seq:   first - 1,
			TS:    time.Now().Format(time.RFC3339),
			Level: "warn",
			Tag:   "logsink",
			Text: fmt.Sprintf("%d log line(s) between seq %d and %d fell out of the in-memory ring; older history is in the database",
				missed, since, first),
		}
		hasGap = true
	}
	if since >= s.seq {
		return nil, s.seq, gap, hasGap
	}
	start := 0
	if since >= first {
		start = int(since-first) + 1
	}
	if f.empty() {
		// tail bounds the initial replay snapshot; batch bounds one catch-up
		// read so a slow reader resumes from cursor instead of skipping ahead.
		if tail > 0 {
			start = max(start, len(s.ring)-tail)
		}
		count := len(s.ring) - start
		if batch > 0 {
			count = min(count, batch)
		}
		lines = make([]LogLine, count)
		n := copy(lines, s.ring[s.slot(start):])
		copy(lines[n:], s.ring)
		return lines, s.seq, gap, hasGap
	}
	cursor = s.seq
	for i := start; i < len(s.ring); i++ {
		l := s.ring[s.slot(i)]
		if batch > 0 && len(lines) >= batch {
			cursor = l.Seq - 1
			break
		}
		if f.matches(l) {
			lines = append(lines, l)
		}
	}
	return lines, cursor, gap, hasGap
}

// gap returns a synthetic warning line when since predates the ring, so a
// reconnecting client knows lines were lost instead of believing it has
// everything; false when nothing is missing.
func (s *logSinkT) gap(since int64) (LogLine, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if since <= 0 || len(s.ring) == 0 {
		return LogLine{}, false
	}
	first := s.ring[s.first].Seq
	if since >= first-1 {
		return LogLine{}, false
	}
	missed := first - since - 1
	s.dropSubs += missed
	return LogLine{
		Seq:   first - 1,
		TS:    time.Now().Format(time.RFC3339),
		Level: "warn",
		Tag:   "logsink",
		Text: fmt.Sprintf("%d log line(s) between seq %d and %d fell out of the in-memory ring; older history is in the database",
			missed, since, first),
	}, true
}

// normalizeCursor maps a resume cursor that exceeds this sink's sequence (it
// came from an earlier server process, whose ids restarted low) back to zero,
// so the replay still delivers the retained startup lines instead of skipping
// them. A cursor within this sink is returned unchanged.
func (s *logSinkT) normalizeCursor(since int64) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if since > s.seq {
		return 0
	}
	return since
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

// Correlation ids a log line already carries in its text. The sink is an
// io.Writer for the standard logger, so there is no context to read them from;
// parsing the stable forms call sites print is the honest source.
var (
	reLogTaskID    = regexp.MustCompile(`(?i)\btasks?/([0-9]{1,18})\b|\btask(?:_id)?[\] =#:]+([0-9]{1,18})\b`)
	reLogSessionID = regexp.MustCompile(`(?i)\bsession(?:_id)?[=: ]+([A-Za-z0-9._:-]{1,64})`)
	reLogTraceID   = regexp.MustCompile(`(?i)\btrace(?:_id)?[=: ]+([0-9a-f]{16,32})\b`)
)

// correlationIDs extracts task/session/trace ids from one log line.
func correlationIDs(line string) (taskID, sessionID, traceID string) {
	if m := reLogTaskID.FindStringSubmatch(line); m != nil {
		taskID = m[1]
		if taskID == "" {
			taskID = m[2]
		}
	}
	if m := reLogSessionID.FindStringSubmatch(line); m != nil {
		sessionID = m[1]
	}
	if m := reLogTraceID.FindStringSubmatch(line); m != nil {
		traceID = strings.ToLower(m[1])
	}
	return
}

// parseLog pulls a level + [tag] out of a standard-logger line; the timestamp is
// the capture time (RFC3339). Lines written by the slog text handler carry the level
// word as level=INFO (or right after the LstdFlags timestamp, "WARN [traffic] ..."):
// that word is the level, and the tag after it is the tag. Lines without a level
// word keep the keyword guess and the leading-tag rule.
func parseLog(line string) LogLine {
	withIDs := func(l LogLine) LogLine {
		l.TaskID, l.SessionID, l.TraceID = correlationIDs(line)
		return l
	}
	msg := line
	// slog's text handler: time=... level=INFO msg=...
	if strings.HasPrefix(msg, "time=") {
		if i := strings.IndexByte(msg, ' '); i > 0 {
			msg = strings.TrimSpace(msg[i+1:])
		}
	}
	// Only the structured prefix counts: in a standard-logger line a URL or
	// message may contain "level=INFO", and that must not override the leading
	// level and tag.
	if strings.HasPrefix(msg, "level=") {
		word := msg[len("level="):]
		if j := strings.IndexByte(word, ' '); j >= 0 {
			word = word[:j]
		}
		if level := slogLevel(strings.ToUpper(strings.TrimSpace(word))); level != "" {
			// A real level always wins over the keyword classifier.
			return withIDs(LogLine{TS: time.Now().Format(time.RFC3339), Level: level, Text: msg})
		}
	}
	// strip the "2006/01/02 15:04:05" LstdFlags prefix if present
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	if word, rest, ok := strings.Cut(msg, " "); ok {
		if level := slogLevel(strings.ToUpper(word)); level != "" {
			tag, text := splitTag(rest)
			return withIDs(LogLine{TS: time.Now().Format(time.RFC3339), Level: level, Tag: tag, Text: text})
		}
	}
	tag, _ := splitTag(msg)
	return withIDs(LogLine{TS: time.Now().Format(time.RFC3339), Level: levelOf(msg), Tag: tag, Text: msg})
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
