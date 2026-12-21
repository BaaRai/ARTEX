package wire

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Chunked body framing, parsed the way a strict peer parses it.
//
// RFC 9112 §7.1 defines a chunk as
//
//	chunk        = chunk-size [ chunk-ext ] CRLF chunk-data CRLF
//	chunk-size   = 1*HEXDIG
//	last-chunk   = 1*("0") [ chunk-ext ] CRLF
//	trailer-section = *( field-line CRLF )
//
// There is no whitespace around chunk-size and no sign: a parser that trims it
// reads a body the target rejects, and then takes the bytes after it as body
// bytes the target never sent as a body. In a tool that measures how two
// parsers disagree, that difference is the finding, so it cannot be smoothed
// over here. The shape view (wireBodyForShape) keeps its deliberate tolerance
// and says so where it parses.

type chunkParseState int

const (
	// chunkIncomplete: the bytes so far are a valid prefix; read more.
	chunkIncomplete chunkParseState = iota
	// chunkComplete: the terminating chunk and its trailer section ended.
	chunkComplete
	// chunkMalformed: a strict peer would reject this body. No amount of
	// further reading makes it valid, so a reader must stop here.
	chunkMalformed
)

var (
	errChunkSizeEmpty    = errors.New("chunk size: empty")
	errChunkSizeNotHex   = errors.New("chunk size: not a hex digit")
	errChunkSizeOverflow = errors.New("chunk size: overflows int64")
	errChunkExt          = errors.New("chunk extension: malformed")
	errChunkLineCRLF     = errors.New("chunk line: missing CRLF")
	errChunkDataCRLF     = errors.New("chunk data: missing CRLF")
	errTrailerCRLF       = errors.New("trailer line: missing CRLF")
)

// parseChunkSize parses a chunk-size line strictly: 1*HEXDIG, then an optional
// chunk-ext. Surrounding whitespace, a sign and a 0x prefix are all rejected,
// because a strict peer rejects them too.
func parseChunkSize(line string) (int64, error) {
	size := line
	if i := strings.IndexByte(line, ';'); i >= 0 {
		size = line[:i]
		if err := validChunkExt(line[i+1:]); err != nil {
			return 0, err
		}
	}
	if size == "" {
		return 0, errChunkSizeEmpty
	}
	var n uint64
	for i := 0; i < len(size); i++ {
		c := size[i]
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, fmt.Errorf("%w: %q", errChunkSizeNotHex, line)
		}
		if n > (math.MaxInt64-d)/16 {
			return 0, fmt.Errorf("%w: %q", errChunkSizeOverflow, line)
		}
		n = n*16 + d
	}
	return int64(n), nil
}

// validChunkExt accepts what RFC 9112 allows after the size: one or more
// ";" token [ "=" ( token / quoted-string ) ]. The content of an extension is
// ignored by every peer, but its shape is not: a space before the ";" belongs
// to the size token and makes the line malformed, and so does an empty name.
func validChunkExt(ext string) error {
	for _, part := range strings.Split(ext, ";") {
		name, value, hasValue := strings.Cut(part, "=")
		if !isChunkExtToken(name) {
			return fmt.Errorf("%w: name %q", errChunkExt, name)
		}
		if !hasValue {
			continue
		}
		if value == "" || (!isChunkExtToken(value) && !isQuotedString(value)) {
			return fmt.Errorf("%w: value %q", errChunkExt, value)
		}
	}
	return nil
}

// isChunkExtToken reports whether s is an RFC 9110 token (tchar+).
func isChunkExtToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return true
}

// isQuotedString reports whether s is a well-formed quoted-string: a DQUOTE,
// then qdtext or quoted-pair up to the closing DQUOTE.
func isQuotedString(s string) bool {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		switch {
		case c == '\\':
			i++
			if i >= len(s)-1 {
				return false
			}
		case c == '"':
			return false
		case c == '\t':
		case c < 0x20 || c == 0x7f:
			return false
		}
	}
	return true
}

// scanChunked walks a chunked body from start. When the body is complete it
// returns the offset just past the trailer section. When it is incomplete it
// returns the offset of the chunk (or the last-chunk line) that needs more
// bytes, so a caller can resume instead of reparsing what it already read.
func scanChunked(body []byte, start int) (end int, state chunkParseState, err error) {
	if start < 0 || start > len(body) {
		start = 0
	}
	i := start
	for {
		chunkStart := i
		nl := bytes.IndexByte(body[i:], '\n')
		if nl < 0 {
			return 0, chunkIncomplete, nil
		}
		line := body[i : i+nl]
		i += nl + 1
		if len(line) == 0 || line[len(line)-1] != '\r' {
			return 0, chunkMalformed, errChunkLineCRLF
		}
		size, perr := parseChunkSize(string(line[:len(line)-1]))
		if perr != nil {
			return 0, chunkMalformed, perr
		}
		if size == 0 {
			// last-chunk: the trailer section ends with an empty line. The
			// resume point is the last-chunk line itself, so a split trailer
			// header is not re-entered from inside a header line.
			for {
				tnl := bytes.IndexByte(body[i:], '\n')
				if tnl < 0 {
					return 0, chunkIncomplete, nil
				}
				tline := body[i : i+tnl]
				i += tnl + 1
				if len(tline) == 0 || tline[len(tline)-1] != '\r' {
					return 0, chunkMalformed, errTrailerCRLF
				}
				if len(tline) == 1 {
					return i, chunkComplete, nil
				}
			}
		}
		if size > int64(len(body)-i) {
			return 0, chunkIncomplete, nil
		}
		i += int(size)
		if len(body)-i < 2 {
			return 0, chunkIncomplete, nil
		}
		if body[i] != '\r' || body[i+1] != '\n' {
			return 0, chunkMalformed, errChunkDataCRLF
		}
		i += 2
		_ = chunkStart
	}
}

// chunkedComplete reports whether body is a complete, strictly framed chunked
// body.
func chunkedComplete(body []byte) bool {
	_, state, _ := scanChunked(body, 0)
	return state == chunkComplete
}

// chunkedCompleteEnd returns the exact byte length of a complete chunked body
// (chunks plus terminating chunk and trailers), or ok=false when the body is
// incomplete or malformed.
func chunkedCompleteEnd(body []byte) (int, bool) {
	end, state, _ := scanChunked(body, 0)
	if state != chunkComplete {
		return 0, false
	}
	return end, true
}

// chunkedProgressAt resumes chunk parsing at start and returns whether the body
// is complete, plus the next resume offset when it is not.
func chunkedProgressAt(body []byte, start int) (complete bool, next int) {
	end, state, _ := scanChunked(body, start)
	if state == chunkComplete {
		return true, end
	}
	// Report the start of the chunk that is still open. Recomputing it from the
	// scan keeps a split trailer header from being re-entered mid-line.
	if resume := chunkResumeOffset(body, start); resume >= 0 {
		return false, resume
	}
	return false, start
}

// chunkResumeOffset returns the offset of the last chunk that did not finish.
func chunkResumeOffset(body []byte, start int) int {
	if start < 0 || start > len(body) {
		start = 0
	}
	i := start
	resume := start
	for {
		nl := bytes.IndexByte(body[i:], '\n')
		if nl < 0 {
			return resume
		}
		line := body[i : i+nl]
		i += nl + 1
		if len(line) == 0 || line[len(line)-1] != '\r' {
			return resume
		}
		size, perr := parseChunkSize(string(line[:len(line)-1]))
		if perr != nil {
			return resume
		}
		resume = i - nl - 1
		if size == 0 {
			return resume
		}
		if size > int64(len(body)-i) {
			return resume
		}
		i += int(size)
		if len(body)-i < 2 {
			return resume
		}
		i += 2
	}
}

// parseChunkSizeLenient is the shape view's parser: it trims surrounding
// whitespace before reading the size. It exists only for wireBodyForShape,
// which dechunks a body to fingerprint it and must not lose a skeleton over a
// framing difference it is not reporting.
func parseChunkSizeLenient(line string) (int64, error) {
	if i := strings.IndexByte(line, ';'); i >= 0 {
		line = line[:i]
	}
	return parseChunkSize(strings.TrimSpace(line))
}
