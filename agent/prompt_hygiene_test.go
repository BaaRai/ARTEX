package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

// Onda 1.4: prompt hygiene guards (cyber-classifier research, ranked mitigations).
// (a) offensive prompts frame the engagement as authorized — plain "hack this
// bank"-style wording is what trips the cyber classifier;
// (b) no phrasing that invites the model to expose raw reasoning in-band —
// "reasoning_extraction" refusals bill at full rate;
// (c) hash guard on the two highest-volume offensive templates so future
// wording changes are deliberate, not accidental.

var promptHygieneTemplates = map[string]string{
	"worker":    workerDefaultTmpl,
	"planner":   plannerDefaultTmpl,
	"goals":     goalsDefaultTmpl,
	"mainagent": mainAgentDefaultTmpl,
	"auto":      autoDefaultTmpl,
	"pentest":   pentestDefaultTmpl,
	"reporter":  ReporterDefaultPrompt,
	"retester":  RetesterDefaultPrompt,
}

// Non-offensive roles never touch targets, so "authorized" framing is not
// required for them (documented exemption per role).
var promptHygieneAuthorizedExempt = map[string]string{
	"goals": "goal decomposer: parses the task description into sub-goals/constraints; it probes nothing itself",
}

func TestPromptHygieneAuthorizedFraming(t *testing.T) {
	for role, tmpl := range promptHygieneTemplates {
		if _, exempt := promptHygieneAuthorizedExempt[role]; exempt {
			continue
		}
		if !strings.Contains(strings.ToLower(tmpl), "authorized") {
			t.Errorf("role %q: built-in prompt lacks 'authorized' engagement framing", role)
		}
	}
}

var reasoningExtractionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)show (your |me your )?(full )?(thinking|reasoning|chain of thought)`),
	regexp.MustCompile(`(?i)<thinking>`),
	regexp.MustCompile(`(?i)put your (reasoning|thinking|chain of thought) in`),
	regexp.MustCompile(`(?i)reasoning (?:field|tag|section|block)`),
	regexp.MustCompile(`(?i)write (out |up )?your (full )?(chain of thought|reasoning steps)`),
}

func TestPromptHygieneNoReasoningExtraction(t *testing.T) {
	for role, tmpl := range promptHygieneTemplates {
		for _, re := range reasoningExtractionPatterns {
			if m := re.FindString(tmpl); m != "" {
				t.Errorf("role %q invites reasoning extraction: %q", role, m)
			}
		}
	}
}

// Digests of the exact template text at the onda-1.4 audit baseline. If these
// change, the test prints the new digest — update only with a conscious edit.
const (
	workerTmplSHA256  = "fb6d0e0419546a03a17a4f510eb89a768b272cec5c39e44a1e0f7f9f51cc85c5"
	plannerTmplSHA256 = "1bd1f553c7bc3a139aa608f13c52422e5201857326e0e7988d55cd521cf8f917"
)

func TestPromptHygieneHashGuard(t *testing.T) {
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	if got := hash(workerDefaultTmpl); got != workerTmplSHA256 {
		t.Errorf("worker prompt digest = %s, want %s — intentional edit? update workerTmplSHA256", got, workerTmplSHA256)
	}
	if got := hash(plannerDefaultTmpl); got != plannerTmplSHA256 {
		t.Errorf("planner prompt digest = %s, want %s — intentional edit? update plannerTmplSHA256", got, plannerTmplSHA256)
	}
}
