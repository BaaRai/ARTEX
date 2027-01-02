package traffic

import (
	"bytes"
	"html"
	"strings"
	"unicode"
	"unicode/utf8"
)

// indexTextFor returns the text that should reach the full-text index for a
// body, as opposed to the bytes stored for display.
//
// Markup is most of what a crawl records: on a real store, HTML was 90% of the
// sampled bodies and its tags, inline scripts and styles carried no searchable
// meaning while taking the bulk of the trigram index. Indexing only the visible
// text measured 71% less input for the same content, and a search for a phrase
// a user can read still matches.
//
// Non-HTML text is returned unchanged: JSON, plain text and source files are
// already the words someone searches for. Binary never reaches this function,
// and the caller still applies maxIndexBody.
func indexTextFor(body []byte, contentType string) string {
	if len(body) == 0 || !looksLikeHTML(body, contentType) {
		return string(body)
	}
	return visibleText(body)
}

// looksLikeHTML reports whether body should be treated as markup. The content
// type decides when it names HTML; otherwise a leading tag settles it, which
// covers servers that send text/plain or no type at all.
func looksLikeHTML(body []byte, contentType string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "html") {
		return true
	}
	if ct != "" && !strings.Contains(ct, "text/plain") && !strings.Contains(ct, "xml") {
		return false
	}
	head := body
	if len(head) > 512 {
		head = head[:512]
	}
	trimmed := bytes.TrimLeftFunc(head, func(r rune) bool {
		return unicode.IsSpace(r)
	})
	if len(trimmed) == 0 || trimmed[0] != '<' {
		return false
	}
	// A doctype, a comment or an element start. Reject the XML declaration so
	// feed and config files stay searchable as they are.
	lower := bytes.ToLower(trimmed)
	for _, tag := range []string{"<!doctype", "<html", "<head", "<body", "<div", "<table", "<p ", "<p>", "<span", "<a "} {
		if bytes.HasPrefix(lower, []byte(tag)) {
			return true
		}
	}
	return false
}

// skipElements are dropped with their content: their text is code or style,
// never something an operator searches for, and a single inline bundle can be
// larger than the page around it.
var skipElements = map[string]bool{
	"script":   true,
	"style":    true,
	"noscript": true,
	"template": true,
	"svg":      true,
	"canvas":   true,
	"iframe":   true,
	"object":   true,
}

// clipToMaxIndexBody bounds one body's contribution to the full-text index after
// extraction, so a page whose markup is large but whose text is small keeps all
// of its text.
func clipToMaxIndexBody(text string) string {
	if len(text) <= maxIndexBody {
		return text
	}
	return string(clipBytes([]byte(text), maxIndexBody))
}

// opensTag reports whether body, which starts with '<', begins an HTML tag. A
// tag starts with a letter (or '!', '?' for a doctype or processing
// instruction) or with '/' for a closing tag. Anything else — "< b", "< 3",
// "<3" — is literal text, and a page full of comparisons must keep its words.
func opensTag(body []byte) bool {
	if len(body) < 2 || body[0] != '<' {
		return false
	}
	c := body[1]
	switch {
	case c == '/' || c == '!' || c == '?':
		return true
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return true
	}
	return false
}

// visibleText strips markup, comments and the content of skipElements, then
// collapses whitespace. It is deliberately a small scanner rather than an HTML
// parser: the input is untrusted bytes of any size, and a malformed document
// must degrade to "some extra words indexed", never to an error or a panic.
func visibleText(body []byte) string {
	var out strings.Builder
	out.Grow(len(body) / 2)

	depth := 0 // >0 while inside a skipped element
	var tag strings.Builder
	inTag := false
	closing := false
	tagDone := false // the current tag name has been read

	writeRune := func(r rune) {
		if depth == 0 {
			out.WriteRune(r)
		}
	}

	for i := 0; i < len(body); {
		c := body[i]
		switch {
		case inTag:
			switch {
			case c == '>':
				inTag = false
				name := strings.ToLower(strings.TrimSpace(tag.String()))
				if name != "" {
					if skipElements[name] {
						if closing {
							if depth > 0 {
								depth--
							}
						} else {
							depth++
						}
					}
					// Block-level tags separate words that would otherwise
					// merge across the boundary.
					if !closing && depth == 0 {
						out.WriteByte(' ')
					}
				}
				tag.Reset()
				closing = false
				tagDone = false
			case c == '/' && tag.Len() == 0:
				closing = true
			case c == '<':
				// A '<' inside a tag: restart the name, as a browser would.
				tag.Reset()
				closing = false
				tagDone = false
			case tagDone:
				// Attributes and their values are ignored.
			case c == ' ' || c == '\t' || c == '\n' || c == '\r':
				tagDone = true
			default:
				tag.WriteByte(c)
			}
			i++
		case c == '<':
			// A comment is dropped whole; so is a doctype or a processing
			// instruction, which end at the first '>'.
			if bytes.HasPrefix(body[i:], []byte("<!--")) {
				if end := bytes.Index(body[i+4:], []byte("-->")); end >= 0 {
					i += 4 + end + 3
					continue
				}
				i = len(body) // unterminated comment: nothing after it is text
				continue
			}
			// A '<' that does not open a tag is literal text, not markup: "a < b"
			// and "if x < 3" are ordinary page content, and treating the rest of
			// the document as a tag name lost every word after it. A tag opens
			// only with a name, a closing slash, or a comment/doctype marker.
			if !opensTag(body[i:]) {
				writeRune('<')
				i++
				continue
			}
			inTag = true
			tag.Reset()
			closing = false
			tagDone = false
			i++
		default:
			r, size := utf8.DecodeRune(body[i:])
			if r == utf8.RuneError && size == 1 {
				// Invalid byte: skip it rather than emit U+FFFD into the index.
				i++
				continue
			}
			writeRune(r)
			i += size
		}
	}

	// Unescape entities only after markup is gone, so an encoded "&lt;script&gt;"
	// stays text and never turns into a tag we would then strip.
	text := html.UnescapeString(out.String())
	return collapseSpace(text)
}

// collapseSpace folds every run of whitespace into one space and trims the
// ends, so a page of nested markup does not fill the index with gaps.
func collapseSpace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}
