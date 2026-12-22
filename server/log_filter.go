package server

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// logFilter narrows log delivery by severity floor, [tag] and task id. The
// zero value matches every line, so a client that sends no filter keeps the
// previous behavior exactly.
type logFilter struct {
	level string // "" | info | warn | error: minimum severity
	tag   string
	task  string
}

// logTagRE bounds a tag to a plausible sink tag. It is matched, never
// interpolated into a query. Sink tags can carry '/' (activity/history) and
// spaces ([task 7]), so both are allowed within the same length bound.
var logTagRE = regexp.MustCompile(`^[A-Za-z0-9_./ #·-]{1,64}$`)

// logTaskRE is a task id in the form the correlation parser extracts.
var logTaskRE = regexp.MustCompile(`^[0-9]{1,18}$`)

// parseLogFilters reads ?level=&tag=&task= from a log request. An invalid
// value is an error (the handler answers 400) rather than silently ignored, so
// a typo cannot look like an empty result.
func parseLogFilters(q url.Values) (logFilter, error) {
	f := logFilter{
		level: strings.ToLower(strings.TrimSpace(q.Get("level"))),
		tag:   strings.TrimSpace(q.Get("tag")),
		task:  strings.TrimSpace(q.Get("task")),
	}
	switch f.level {
	case "", "info", "warn", "error":
	default:
		return f, fmt.Errorf("level must be one of info, warn, error")
	}
	if f.tag != "" && !logTagRE.MatchString(f.tag) {
		return f, fmt.Errorf("tag must be 1-64 characters of letters, digits, '.', '_', '-', '/', '#', '·' or space")
	}
	if f.task != "" && !logTaskRE.MatchString(f.task) {
		return f, fmt.Errorf("task must be a numeric task id")
	}
	return f, nil
}

// empty reports whether no filter is set (the legacy code path).
func (f logFilter) empty() bool { return f.level == "" && f.tag == "" && f.task == "" }

// logLevelRank orders the sink's levels; an unknown level counts as info.
func logLevelRank(level string) int {
	switch strings.ToLower(level) {
	case "error":
		return 3
	case "warn":
		return 2
	default:
		return 1
	}
}

// matches reports whether one line passes the filter. Task is the correlation
// id parsed from the line (live) or from its persisted text (history).
func (f logFilter) matches(l LogLine) bool {
	if f.level != "" && logLevelRank(l.Level) < logLevelRank(f.level) {
		return false
	}
	if f.tag != "" && !strings.EqualFold(l.Tag, f.tag) {
		return false
	}
	if f.task != "" && l.TaskID != f.task {
		return false
	}
	return true
}
