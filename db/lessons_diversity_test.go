package db

import (
	"reflect"
	"testing"
)

func diversifyIDs(lessons []Lesson, perCue int) []int64 {
	out := DiversifyLessons(lessons, perCue)
	ids := make([]int64, len(out))
	for i, l := range out {
		ids[i] = l.ID
	}
	return ids
}

// TestDiversifyLessonsPerCue pins the exact cue-space dedup: with perCue=1 the
// first lesson of each cue survives in order; perCue=2 keeps the first two of a
// repeated cue; perCue<=0 keeps everything (the disable twin).
func TestDiversifyLessonsPerCue(t *testing.T) {
	in := []Lesson{
		{ID: 1, Cue: "xss"},
		{ID: 2, Cue: "xss"},
		{ID: 3, Cue: "ssrf"},
		{ID: 4, Cue: "xss"},
		{ID: 5, Cue: "idor"},
	}
	if got := diversifyIDs(in, 1); !reflect.DeepEqual(got, []int64{1, 3, 5}) {
		t.Fatalf("perCue=1 ids = %v, want [1 3 5]", got)
	}
	if got := diversifyIDs(in, 2); !reflect.DeepEqual(got, []int64{1, 2, 3, 5}) {
		t.Fatalf("perCue=2 ids = %v, want [1 2 3 5]", got)
	}
	if got := diversifyIDs(in, 0); !reflect.DeepEqual(got, []int64{1, 2, 3, 4, 5}) {
		t.Fatalf("perCue=0 (disabled) ids = %v, want [1 2 3 4 5]", got)
	}
	if got := diversifyIDs(in, -1); !reflect.DeepEqual(got, []int64{1, 2, 3, 4, 5}) {
		t.Fatalf("perCue=-1 (disabled) ids = %v, want [1 2 3 4 5]", got)
	}
}

// TestDiversifyLessonsNormalizesCue proves the cue match folds case and
// whitespace the same way the dedupe key does, so "SQL  Injection" and
// "sql injection" are one cue family.
func TestDiversifyLessonsNormalizesCue(t *testing.T) {
	in := []Lesson{
		{ID: 10, Cue: "SQL  Injection"},
		{ID: 11, Cue: "sql injection"},
		{ID: 12, Cue: "xss"},
	}
	if got := diversifyIDs(in, 1); !reflect.DeepEqual(got, []int64{10, 12}) {
		t.Fatalf("normalized perCue=1 ids = %v, want [10 12]", got)
	}
}

// TestDiversifyLessonsOrderPreserved is the positive twin of the dedup: when
// every cue is distinct, nothing is dropped and order is unchanged.
func TestDiversifyLessonsOrderPreserved(t *testing.T) {
	in := []Lesson{
		{ID: 7, Cue: "a"},
		{ID: 8, Cue: "b"},
		{ID: 9, Cue: "c"},
	}
	if got := diversifyIDs(in, 1); !reflect.DeepEqual(got, []int64{7, 8, 9}) {
		t.Fatalf("distinct-cue perCue=1 ids = %v, want [7 8 9]", got)
	}
}

// TestDiversifyLessonsEmptyAndSingle checks the trivial inputs return unchanged.
func TestDiversifyLessonsEmptyAndSingle(t *testing.T) {
	if got := DiversifyLessons(nil, 1); len(got) != 0 {
		t.Fatalf("nil input len = %d, want 0", len(got))
	}
	one := []Lesson{{ID: 1, Cue: "xss"}}
	if got := diversifyIDs(one, 1); !reflect.DeepEqual(got, []int64{1}) {
		t.Fatalf("single input ids = %v, want [1]", got)
	}
}
