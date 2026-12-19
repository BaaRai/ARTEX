package report

import (
	"bytes"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
)

// Only block structure matters here. Leave the author's inline Markdown alone.
var reportBlocks = parser.NewParser(parser.WithBlockParsers(parser.DefaultBlockParsers()...))

// unclosedFence returns the delimiter of a top-level code block that would
// absorb the next section. A fence inside a list or quote ends with its parent.
func unclosedFence(s string) string {
	if !strings.Contains(s, "```") && !strings.Contains(s, "~~~") {
		return ""
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")

	// A closed block excludes the following blank line. An open block
	// consumes it, even if the opening fence was the last line of the body.
	source := []byte(s + "\n\n")
	doc := reportBlocks.Parse(text.NewReader(source))
	block, ok := doc.LastChild().(*ast.FencedCodeBlock)
	if !ok {
		return ""
	}
	lines := block.Lines()
	if lines.Len() == 0 || lines.At(lines.Len()-1).Stop != len(source) {
		return ""
	}

	// Goldmark stores the content lines, excluding the opener. Recover the
	// original delimiter from the line immediately before the first one.
	end := bytes.LastIndexByte(source[:lines.At(0).Start], '\n')
	if end < 0 {
		return ""
	}
	start := bytes.LastIndexByte(source[:end], '\n') + 1
	opener := bytes.TrimLeft(source[start:end], " ")
	n := 0
	for n < len(opener) && opener[n] == opener[0] {
		n++
	}
	return string(opener[:n])
}
