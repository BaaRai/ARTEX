package agent

import (
	"strings"
	"testing"
)

// T5 (onda 5.3) pins: the assessment section is operator text OUTSIDE the data
// envelope, appended after the lessons frame, and vanishes byte-perfectly when
// no guidance exists.

func TestFrameAssessmentBlock(t *testing.T) {
	if got := frameAssessmentBlock(""); got != "" {
		t.Fatalf("empty block framed to %q, want \"\"", got)
	}

	block := "### Risk areas\npayments path\n"
	want := "\n\n## ASSESSMENT GUIDANCE (operator-provided; constraints are BINDING)\n" + block
	got := frameAssessmentBlock(block)
	if got != want {
		t.Fatalf("frame mismatch:\n got=%q\nwant=%q", got, want)
	}

	// Operator text stays out of the data envelope: no nonce open/close markers.
	for _, frag := range []string{dataOpenPrefix, dataClosePrefix} {
		if strings.Contains(got, frag) {
			t.Fatalf("framed guidance must not carry the data envelope (%q present):\n%s", frag, got)
		}
	}

	// Composition-level snapshot of the planner sysBody expression
	// (planner.go: plannerSystem(...) + frameLessonsBlock(...) + frameAssessmentBlock(...)).
	base := plannerSystem("goal", "/data", "/work")
	noF9 := base + frameLessonsBlock("") + frameAssessmentBlock("")
	if noF9 != base {
		t.Fatal("prompt without F9 guidance must be byte-identical to the baseline")
	}
	withA := base + frameLessonsBlock("") + frameAssessmentBlock(block)
	if !strings.HasSuffix(withA, want) {
		t.Fatal("sysBody with assessment must end with the framed block")
	}
	lessonsFramed := frameLessonsBlock("L") // one nonce per call: capture it once
	both := base + lessonsFramed + frameAssessmentBlock(block)
	if !strings.HasSuffix(both, want) || !strings.Contains(both, lessonsFramed) {
		t.Fatal("lessons frame must stay before the assessment frame")
	}
}
