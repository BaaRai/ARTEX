// Package homoglyph detects text that mixes writing systems or contains
// characters that look like Latin letters but belong to another script.
//
// It is a heuristic, advisory detector: callers decide what to do with a
// report (log it, show a warning, or block it). The package itself never
// rejects input, so it can be used on untrusted text without changing the
// behaviour of a command by accident.
//
// Detection is per whitespace-separated token. A token is suspicious when:
//
//   - it contains strictly more Latin letters than letters from other
//     scripts, at least one letter from another script with a known Latin
//     lookalike (the classic homoglyph pattern);
//   - it contains a fullwidth or mathematical-alphanumeric letter whose
//     compatibility decomposition is a Latin letter.
//
// A token that is mostly non-Latin (for example a Cyrillic word with a Latin
// initial, or "St.Петербург") is not reported, because foreign text is
// legitimate. That trades some recall for fewer false positives. The detector
// can also miss a mostly non-Latin token with one Latin-looking substitution,
// and it can flag a legitimate mixed-script identifier that is mostly Latin.
// It is a triage signal, not a proof of intent.
package homoglyph

import (
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Script identifies the writing system of a letter.
type Script string

const (
	// ScriptCommon covers characters that do not belong to a single writing
	// system, including fullwidth and mathematical-alphanumeric forms.
	ScriptCommon   Script = "common"
	ScriptLatin    Script = "latin"
	ScriptCyrillic Script = "cyrillic"
	ScriptGreek    Script = "greek"
	ScriptOther    Script = "other"
)

// Finding describes one suspicious rune in the input. Offset is a byte
// offset into the string passed to Detect.
type Finding struct {
	// Token is the whitespace-separated token the rune belongs to.
	Token string
	// Offset is the byte offset of Rune in the original input.
	Offset int
	// Rune is the original character.
	Rune rune
	// Script is the writing system of Rune.
	Script Script
	// Skeleton is the Latin letter Rune resembles, when known.
	Skeleton rune
	// Reason is "mixed-script" or "confusable".
	Reason string
	// Dominant is the script that outnumbered the other scripts in the
	// token. It is empty for "confusable" findings.
	Dominant Script
}

// Result is the outcome of Detect. A zero Result is clean.
type Result struct {
	Findings []Finding
}

// Suspicious reports whether the result contains at least one finding.
func (r Result) Suspicious() bool { return len(r.Findings) > 0 }

// Detect scans text and returns one finding per suspicious rune. Findings
// are ordered by their position in the input. An empty or whitespace-only
// input yields a clean result.
func Detect(text string) Result {
	var res Result
	if text == "" {
		return res
	}

	var token []rune
	var letters []letter
	flush := func() {
		analyzeToken(string(token), letters, &res)
		token = nil
		letters = nil
	}

	for offset, r := range text {
		if unicode.IsSpace(r) {
			flush()
			continue
		}
		token = append(token, r)
		if unicode.IsLetter(r) {
			letters = append(letters, letter{r: r, script: scriptOf(r), offset: offset})
		}
	}
	flush()
	return res
}

// IsSuspicious is a convenience wrapper around Detect for callers that only
// need a boolean.
func IsSuspicious(text string) bool {
	return Detect(text).Suspicious()
}

// analyzeToken reports letters whose script differs from the token's
// dominant script, plus fullwidth/mathematical letters outside any script.
func analyzeToken(token string, letters []letter, res *Result) {
	if len(letters) == 0 {
		return
	}

	counts := map[Script]int{}
	for _, l := range letters {
		if l.script != ScriptCommon {
			counts[l.script]++
		}
	}
	if len(counts) == 0 {
		// Only digits and punctuation: nothing to compare.
		return
	}

	if len(counts) > 1 {
		// Only flag a mixed token when Latin characters strictly outnumber the
		// other-script letters, and only when the other-script letter has a
		// known Latin lookalike. That is the "Latin word with hidden
		// homoglyphs" pattern. A non-Latin character without a Latin skeleton
		// (for example 東 in "abc東") is ordinary mixed-script text, and
		// a 50/50 split is not a majority.
		other := counts[ScriptCyrillic] + counts[ScriptGreek] + counts[ScriptOther]
		if counts[ScriptLatin] <= other {
			return
		}
		for _, l := range letters {
			if l.script == ScriptCommon || l.script == ScriptLatin {
				continue
			}
			skeleton, ok := skeletonOf(l.r)
			if !ok || skeleton == l.r {
				// No known Latin lookalike: ordinary mixed-script text
				// such as "abc東", not a homoglyph.
				continue
			}
			res.Findings = append(res.Findings, newFinding(token, l, "mixed-script", ScriptLatin))
		}
		return
	}

	// One script only: report compatibility letters (fullwidth or
	// mathematical alphanumeric) that decompose to a Latin letter. A
	// non-Latin word is left alone, since it may be a legitimate foreign
	// word.
	for _, l := range letters {
		if l.script != ScriptLatin && l.script != ScriptCommon && l.script != ScriptOther {
			continue
		}
		if skeleton, ok := skeletonOf(l.r); ok && skeleton != l.r {
			res.Findings = append(res.Findings, newFinding(token, l, "confusable", ""))
		}
	}
}

// letter is a letter seen inside one token.
type letter struct {
	r      rune
	script Script
	offset int
}

// newFinding builds a finding for l. dominant is empty when the token has a
// single script.
func newFinding(token string, l letter, reason string, dominant Script) Finding {
	f := Finding{
		Token:    token,
		Offset:   l.offset,
		Rune:     l.r,
		Script:   l.script,
		Reason:   reason,
		Dominant: dominant,
	}
	if skeleton, ok := skeletonOf(l.r); ok && skeleton != l.r {
		f.Skeleton = skeleton
	}
	return f
}

// scriptOf returns the Unicode script of r. Common is returned for
// non-letters and for characters whose script is not one we track.
func scriptOf(r rune) Script {
	switch {
	case unicode.Is(unicode.Latin, r):
		return ScriptLatin
	case unicode.Is(unicode.Cyrillic, r):
		return ScriptCyrillic
	case unicode.Is(unicode.Greek, r):
		return ScriptGreek
	case unicode.IsLetter(r):
		return ScriptOther
	}
	return ScriptCommon
}

// confusables maps Cyrillic and Greek letters to the Latin letter they
// resemble. This is the small, auditable subset used for detection; it is
// not a full Unicode confusables table.
var confusables = map[rune]rune{
	// Cyrillic uppercase.
	'А': 'A', 'В': 'B', 'С': 'C', 'Е': 'E', 'Н': 'H', 'І': 'I',
	'Ј': 'J', 'К': 'K', 'М': 'M', 'О': 'O', 'Р': 'P', 'Т': 'T',
	'Х': 'X', 'У': 'Y',
	// Cyrillic lowercase.
	'а': 'a', 'в': 'b', 'с': 'c', 'е': 'e', 'н': 'h', 'і': 'i',
	'ј': 'j', 'к': 'k', 'м': 'm', 'о': 'o', 'р': 'p', 'т': 't',
	'х': 'x', 'у': 'y', 'һ': 'h', 'ү': 'y',
	// Greek uppercase.
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
	'Υ': 'Y', 'Χ': 'X',
	// Greek lowercase.
	'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
}

// skeletonOf returns the Latin letter r resembles, if known. Compatibility
// decompositions (fullwidth forms, mathematical alphanumeric symbols) are
// handled with NFKD so the table stays small.
func skeletonOf(r rune) (rune, bool) {
	if s, ok := confusables[r]; ok {
		return s, true
	}
	folded := []rune(norm.NFKD.String(string(r)))
	if len(folded) == 1 && folded[0] != r && unicode.IsLetter(folded[0]) {
		return folded[0], true
	}
	return r, false
}
