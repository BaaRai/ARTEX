package agent

import (
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// LessonSignal is the STRUCTURED read of the RSI lesson library used by the
// planner's intent path. It is distinct from the prose block (SetLessonsBlock /
// RenderLessons), which only ever reaches the model as text and is never
// consulted in code. This signal reads a lesson's structured fields (kind + cue)
// and lets addOneIntent deprioritize a candidate exploration intent whose
// summary matches a lesson that warns against it (negative/caution), and boost
// one a positive lesson recommends. The frontier dispatches intents by
// priority DESC (db/exploration.go ClaimIntent, db/intent_schedule.go), so a
// lowered priority ranks the intent below a neutral one.
//
// Both paths are gated by the SAME env switch (ARTEX_RSI_LESSONS_ENABLED +
// ARTEX_RSI_LESSONS=inject); see server/lessons.go wireTaskLessons. A zero
// LessonSignal (the default for every existing ToolSet construction and for
// off/shadow mode) is inert: adjust returns the base priority unchanged.
type LessonSignal struct {
	discourage []string // normalized cues from negative + caution lessons
	encourage  []string // normalized cues from positive lessons
}

// Priority deltas applied on a cue match. A discouraging lesson lowers the
// intent's priority so the frontier dispatches it after neutral intents; a
// recommending lesson raises it. Deprioritization never drops below
// lessonMinPriority, so a warned-against direction stays visible and
// dispatchable (the prose block already tells the model to verify before reuse)
// rather than being silently dropped.
const (
	lessonDiscourageDelta = -3
	lessonEncourageDelta  = 2
	lessonMinPriority     = 1
	lessonMaxPriority     = 10
	lessonCueMinRunes     = 4
)

// lessonCueStoplist drops cues too generic to match intents without flooding
// false positives. "finding" is the ExtractLessonsForTask fallback cue used
// when a finding has no vulnclass or name (db/lessons.go), so it carries no
// topical signal.
var lessonCueStoplist = map[string]bool{"finding": true}

// NewLessonSignal builds the structured signal from the lessons already selected
// for a task (db.TaskLessons). It reads each lesson's kind and cue — the exact
// structured fields the prose path flattens away — so the planner can act on
// them in code. Empty / stoplisted / too-short cues are skipped.
func NewLessonSignal(lessons []db.Lesson) LessonSignal {
	var sig LessonSignal
	for _, l := range lessons {
		cue := normalizeCue(l.Cue)
		if cue == "" {
			continue
		}
		switch l.Kind {
		case "negative", "caution":
			sig.discourage = append(sig.discourage, cue)
		case "positive":
			sig.encourage = append(sig.encourage, cue)
		}
	}
	return sig
}

// Empty reports whether the signal carries no actionable cue. An empty signal
// leaves every intent's priority untouched.
func (s LessonSignal) Empty() bool {
	return len(s.discourage) == 0 && len(s.encourage) == 0
}

// adjust returns the lesson-adjusted priority for a candidate intent and, when
// a discouraging cue matched, a short shadow-warning string recording why
// (empty otherwise). A discouraging match wins over an encouraging one: a
// direction a prior task warned against is never boosted. The result is clamped
// to [lessonMinPriority, lessonMaxPriority]. A zero/empty signal returns base
// unchanged with no warning.
func (s LessonSignal) adjust(base int, summary string) (int, string) {
	if s.Empty() {
		return base, ""
	}
	norm := normalizeCue(summary)
	if norm == "" {
		return base, ""
	}
	if cue, ok := matchCue(s.discourage, norm); ok {
		adj := clampPriority(base + lessonDiscourageDelta)
		return adj, "a prior-task lesson warns against this direction (cue " + cue + "); deprioritized from " + strconv.Itoa(base) + " to " + strconv.Itoa(adj) + " — verify before reuse"
	}
	if _, ok := matchCue(s.encourage, norm); ok {
		return clampPriority(base + lessonEncourageDelta), ""
	}
	return base, ""
}

// matchCue returns the first cue that occurs as a substring of the normalized
// summary. Both sides are already lowercased and whitespace-collapsed.
func matchCue(cues []string, normSummary string) (string, bool) {
	for _, cue := range cues {
		if strings.Contains(normSummary, cue) {
			return cue, true
		}
	}
	return "", false
}

// normalizeCue lowercases, collapses whitespace, and drops cues that are too
// short or stoplisted (returns "").
func normalizeCue(s string) string {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	if len([]rune(s)) < lessonCueMinRunes || lessonCueStoplist[s] {
		return ""
	}
	return s
}

func clampPriority(p int) int {
	if p < lessonMinPriority {
		return lessonMinPriority
	}
	if p > lessonMaxPriority {
		return lessonMaxPriority
	}
	return p
}
