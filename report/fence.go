package report

import (
	"regexp"
	"strings"
)

var (
	listMarker      = regexp.MustCompile(`^([-+*]|[0-9]{1,9}[.)])([ \t]+|$)`)
	thematicBreak   = regexp.MustCompile(`^((-[ \t]*){3,}|(\*[ \t]*){3,}|(_[ \t]*){3,})$`)
	setextUnderline = regexp.MustCompile(`^(=+|-+)[ \t]*$`)
	headingStart    = regexp.MustCompile(`^#{1,6}([ \t]|$)`)
	blankLine       = regexp.MustCompile(`^[ \t]*$`)
)

// Fence-like lines in raw HTML are literal. CommonMark §4.6 gives each
// block type its own terminator, including a blank line for block tags.
var htmlBlocks = []struct{ start, end *regexp.Regexp }{
	{regexp.MustCompile(`(?i)^<(pre|script|style|textarea)([ \t>]|$)`), regexp.MustCompile(`(?i)</(pre|script|style|textarea)>`)},
	{regexp.MustCompile(`^<!--`), regexp.MustCompile(`-->`)},
	{regexp.MustCompile(`^<\?`), regexp.MustCompile(`\?>`)},
	{regexp.MustCompile(`^<![a-zA-Z]`), regexp.MustCompile(`>`)},
	{regexp.MustCompile(`^<!\[CDATA\[`), regexp.MustCompile(`\]\]>`)},
	{regexp.MustCompile(`(?i)^</?(address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|` +
		`dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|` +
		`iframe|legend|li|link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|` +
		`table|tbody|td|tfoot|th|thead|title|tr|track|ul)([ \t>]|/>|$)`), blankLine},
}

// A type 7 HTML block requires a complete tag. Quoted values can contain
// angle brackets, while an equals sign must be followed by a value.
const (
	tagName        = `[A-Za-z][A-Za-z0-9-]*`
	attributeName  = `[A-Za-z_:][A-Za-z0-9_.:-]*`
	attributeValue = `("[^"]*"|'[^']*'|[^[:space:]"'=<>\x60]+)`
	attribute      = `[ \t]+` + attributeName + `([ \t]*=[ \t]*` + attributeValue + `)?`
)

var standaloneTag = regexp.MustCompile(`^<(/` + tagName + `[ \t]*|` + tagName + `(` + attribute + `)*[ \t]*/?)>[ \t]*$`)

func htmlBlockEnd(line string, paragraph bool) *regexp.Regexp {
	if !strings.HasPrefix(line, "<") {
		return nil
	}
	for _, block := range htmlBlocks {
		if block.start.MatchString(line) {
			return block.end
		}
	}
	if !paragraph && standaloneTag.MatchString(line) {
		return blankLine
	}
	return nil
}

// Only a top-level block can extend into the next finding. In particular,
// the indented closer of "- ~~~text" must not become a new opening fence.
type fenceContext struct {
	listIndent int
	paragraph  bool
	htmlEnd    *regexp.Regexp
}

// Tabs advance to the next multiple of four columns. Both leading indentation
// and the whitespace after a list marker count toward the item content column.
func markdownIndent(space string, column int) int {
	for _, ch := range space {
		if ch == '\t' {
			column += 4 - column%4
		} else {
			column++
		}
	}
	return column
}

func (c *fenceContext) skip(line string, indent int) bool {
	if c.htmlEnd != nil {
		if c.htmlEnd.MatchString(line) {
			c.htmlEnd = nil
		}
		return true
	}
	if line == "" {
		c.paragraph = false
		return true
	}
	// Four extra columns continue the paragraph or form indented code.
	// Neither starts a new paragraph nor ends an existing one.
	if indent >= c.listIndent+4 {
		return true
	}
	if c.listIndent > 0 && indent >= c.listIndent {
		// A heading or thematic break in the item ends its paragraph.
		// The next dedented line cannot be a lazy continuation of it.
		c.paragraph = isParagraphLine(line) && !thematicBreak.MatchString(line) &&
			!(c.paragraph && setextUnderline.MatchString(line))
		return true
	}
	if indent > 3 {
		return true
	}
	// A setext underline ends the preceding paragraph. An ordered list
	// after that heading can start at any number.
	if thematicBreak.MatchString(line) || (c.paragraph && c.listIndent == 0 && setextUnderline.MatchString(line)) {
		c.listIndent, c.paragraph = 0, false
		return true
	}
	if end := htmlBlockEnd(line, c.paragraph); end != nil {
		c.listIndent, c.paragraph = 0, false
		if !end.MatchString(line) {
			c.htmlEnd = end
		}
		return true
	}
	if marker := listMarker.FindStringSubmatch(line); marker != nil {
		content := line[len(marker[0]):]
		// An ordered list can interrupt prose only at 1 (CommonMark §5.2).
		number := marker[1][:len(marker[1])-1]
		interrupt := content != "" && (number == "" || strings.TrimLeft(number, "0") == "1")
		// A sibling item may start at another number, even when it
		// switches from a bullet list to an ordered list.
		if c.listIndent > 0 || !c.paragraph || interrupt {
			start := indent + len(marker[1])
			c.listIndent = markdownIndent(marker[2], start)
			if content == "" || c.listIndent-start > 4 {
				c.listIndent = start + 1
			}
			c.paragraph = isParagraphLine(content)
			return true
		}
	}
	// A list paragraph may continue without indentation until a blank
	// line or another block interrupts it.
	lazy := c.listIndent > 0 && c.paragraph
	c.paragraph = isParagraphLine(line)
	if lazy && c.paragraph {
		return true
	}
	c.listIndent = 0
	return false
}

func isParagraphLine(line string) bool {
	return line != "" && !strings.HasPrefix(line, ">") && !headingStart.MatchString(line) &&
		!strings.HasPrefix(line, "```") && !strings.HasPrefix(line, "~~~")
}

// unclosedFence returns the delimiter of a top-level fence still open at EOF.
// Shorter runs, the other fence character, and closing runs followed by text
// are code content, not closing fences (CommonMark §4.5).
func unclosedFence(s string) string {
	if !strings.Contains(s, "```") && !strings.Contains(s, "~~~") {
		return ""
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	fence := ""
	var context fenceContext
	for line := range strings.SplitSeq(s, "\n") {
		content := strings.TrimLeft(line, " \t")
		indent := markdownIndent(line[:len(line)-len(content)], 0)
		line = content
		if fence == "" && context.skip(line, indent) {
			continue
		}
		if indent > 3 || len(line) < 3 || (line[0] != '`' && line[0] != '~') {
			continue
		}
		n := 1
		for n < len(line) && line[n] == line[0] {
			n++
		}
		if n < 3 {
			continue
		}
		tail := line[n:]
		if fence == "" {
			// A backtick in the info string makes this an ordinary text line.
			if line[0] == '`' && strings.ContainsRune(tail, '`') {
				continue
			}
			fence = line[:n]
		} else if line[0] == fence[0] && n >= len(fence) && strings.Trim(tail, " \t") == "" {
			fence = ""
		}
	}
	return fence
}
