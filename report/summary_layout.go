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
		case trimmed[0] == '#':
			run := len(trimmed) - len(strings.TrimLeft(trimmed, "#"))
			lines[i] = indent + strings.Repeat(`\#`, run) + trimmed[run:]
		case trimmed[0] == '>':
			lines[i] = indent + escapeCopiedQuote(trimmed, repeatsTitle)
		case summarySeparator(trimmed):
			lines[i] = indent + `\` + trimmed
		}
	}
	return strings.Join(lines, "\n")
}

// escapeCopiedQuote keeps a copied blockquote inside its section. The quote
// marker itself is written literally when the summary repeats the report title,
// and a heading marker the quote carries is always escaped: Goldmark renders
// "> ## text" as a heading node, which would otherwise appear as an extra
// report section.
func escapeCopiedQuote(line string, escapeQuote bool) string {
	var out strings.Builder
	rest := line
	for len(rest) > 0 && rest[0] == '>' {
		run := len(rest) - len(strings.TrimLeft(rest, ">"))
		if escapeQuote {
			out.WriteString(strings.Repeat(`\>`, run))
		} else {
			out.WriteString(rest[:run])
		}
		rest = rest[run:]
		if strings.HasPrefix(rest, " ") {
			out.WriteByte(' ')
			rest = rest[1:]
		}
	}
	if strings.HasPrefix(rest, "#") {
		run := len(rest) - len(strings.TrimLeft(rest, "#"))
		out.WriteString(strings.Repeat(`\#`, run))
		rest = rest[run:]
	} else if rest != "" && summarySeparator(rest) {
		out.WriteByte('\\')
	}
	return out.String() + rest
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
