package report

import (
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

var summaryLineEndings = strings.NewReplacer("\r\n", "\n", "\r", "\n")

// keepSummaryInSection leaves prose, lists and code in the summary, while
// writing copied section markers as literal text instead of report structure.
func keepSummaryInSection(summary string, repeatsTitle bool) string {
	if !strings.ContainsAny(summary, "#>=*-_") {
		return summary
	}
	summary = summaryLineEndings.Replace(summary)
	code := summaryCodeRanges(summary)
	lines := strings.Split(summary, "\n")
	offset := 0
	for i, line := range lines {
		start := offset
		offset += len(line) + 1
		for len(code) > 0 && code[0].Stop <= start {
			code = code[1:]
		}
		if len(code) > 0 && code[0].Start < offset {
			continue
		}
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" {
			continue
		}
		indent := line[:len(line)-len(trimmed)]
		switch {
		case trimmed[0] == '#' || (repeatsTitle && trimmed[0] == '>'):
			mark := string(trimmed[0])
			run := len(trimmed) - len(strings.TrimLeft(trimmed, mark))
			lines[i] = indent + strings.Repeat(`\`+mark, run) + trimmed[run:]
		case summarySeparator(trimmed):
			lines[i] = indent + `\` + trimmed
		}
	}
	return strings.Join(lines, "\n")
}

// Code blocks own their source lines. Markdown punctuation inside them is
// already literal; adding backslashes would change the example being shown.
func summaryCodeRanges(summary string) []text.Segment {
	root := goldmark.DefaultParser().Parse(text.NewReader([]byte(summary)))
	var ranges []text.Segment
	_ = ast.Walk(root, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if n.Type() == ast.TypeInline {
			return ast.WalkSkipChildren, nil
		}
		if n.Kind() == ast.KindCodeBlock || n.Kind() == ast.KindFencedCodeBlock {
			lines := n.Lines()
			if lines.Len() > 0 {
				ranges = append(ranges, text.NewSegment(lines.At(0).Start, lines.At(lines.Len()-1).Stop))
			}
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	return ranges
}

func summarySeparator(s string) bool {
	s = strings.TrimRight(s, " \t")
	mark := s[0]
	if !strings.ContainsRune("=-*_", rune(mark)) {
		return false
	}
	count := 0
	for i := range len(s) {
		switch s[i] {
		case mark:
			count++
		case ' ', '\t':
		default:
			return false
		}
	}
	if count == len(s) && (mark == '=' || mark == '-') {
		return true // a Setext underline can be a single '=' or '-'
	}
	return mark != '=' && count >= 3
}
