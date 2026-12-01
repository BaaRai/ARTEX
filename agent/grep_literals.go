package agent

import (
	"bytes"
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

// grepLiteralFileMatcher accelerates filename-only searches without guessing
// from punctuation. Parse RE2's syntax and accept only a bounded, finite set of
// case-sensitive literal strings. Everything else keeps the existing matcher.
func grepLiteralFileMatcher(pattern string, multiline bool) func([]byte) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	literals, ok := grepLiteralAlternatives(re)
	if !ok || len(literals) == 0 {
		return nil
	}
	needles := make([][]byte, 0, len(literals))
	for _, s := range literals {
		// Empty matches and replacement runes have special regexp semantics,
		// including matches against malformed UTF-8. Leave them to regexp.
		if s == "" || strings.ContainsRune(s, utf8.RuneError) || (!multiline && strings.ContainsRune(s, '\n')) {
			return nil
		}
		needles = append(needles, []byte(s))
	}
	return func(data []byte) bool {
		for _, needle := range needles {
			if bytes.Contains(data, needle) {
				return true
			}
		}
		return false
	}
}

func grepLiteralAlternatives(re *syntax.Regexp) ([]string, bool) {
	const maxAlternatives = 32
	const maxLiteralBytes = 4096
	if re.Flags&syntax.FoldCase != 0 {
		return nil, false
	}
	switch re.Op {
	case syntax.OpLiteral:
		s := string(re.Rune)
		return []string{s}, len(s) <= maxLiteralBytes
	case syntax.OpEmptyMatch:
		return []string{""}, true
	case syntax.OpCapture:
		return grepLiteralAlternatives(re.Sub[0])
	case syntax.OpAlternate:
		var out []string
		for _, sub := range re.Sub {
			ss, ok := grepLiteralAlternatives(sub)
			if !ok || len(out)+len(ss) > maxAlternatives {
				return nil, false
			}
			out = append(out, ss...)
		}
		return out, true
	case syntax.OpConcat:
		out := []string{""}
		for _, sub := range re.Sub {
			ss, ok := grepLiteralAlternatives(sub)
			if !ok || len(out)*len(ss) > maxAlternatives {
				return nil, false
			}
			var next []string
			for _, prefix := range out {
				for _, suffix := range ss {
					if len(prefix)+len(suffix) > maxLiteralBytes {
						return nil, false
					}
					next = append(next, prefix+suffix)
				}
			}
			out = next
		}
		return out, true
	default:
		return nil, false
	}
}
