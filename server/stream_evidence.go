package server

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// parseStreamHeader parses one traffic.StreamTranscript frame header line of
// the form "#<seq> bytes=<len>[ <event>]" (without its trailing '\n') and
// returns <len>. Only ASCII digits are accepted for <seq> and <len>.
func parseStreamHeader(line []byte) (int, bool) {
	if len(line) == 0 || line[0] != '#' {
		return 0, false
	}
	i := 1
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i == 1 || !bytes.HasPrefix(line[i:], []byte(" bytes=")) {
		return 0, false
	}
	rest := line[i+len(" bytes="):]
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	if j == 0 || (j < len(rest) && rest[j] != ' ') {
		return 0, false
	}
	n, err := strconv.Atoi(string(rest[:j]))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// streamMessages returns the messages of a bound WebSocket or SSE exchange, and nil
// for any other body. Each frame is length-delimited by its header, so payload
// content cannot forge additional message boundaries.
func streamMessages(snap db.TrafficEvidenceSnapshot, body []byte) []string {
	ct := strings.ToLower(snap.ContentType)
	if ct != "websocket" && !strings.Contains(ct, "text/event-stream") || len(body) == 0 {
		return nil
	}
	var out []string
	pos := 0
	for pos < len(body) {
		nl := bytes.IndexByte(body[pos:], '\n')
		if nl < 0 {
			return nil
		}
		n, ok := parseStreamHeader(body[pos : pos+nl])
		if !ok {
			return nil
		}
		payloadStart := pos + nl + 1
		if n > len(body)-payloadStart-1 || body[payloadStart+n] != '\n' {
			return nil
		}
		out = append(out, strings.TrimSpace(string(body[payloadStart:payloadStart+n])))
		pos = payloadStart + n + 1
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// stripRejectedEmbeddedJSON scans a non-JSON-valid stream message for embedded
// JSON objects (single-line, multi-line, or truncated/unclosed tails) and runs
// each candidate through classifyBoundBody before any per-line fallback.
// Rejected object spans are removed so their interior lines cannot survive line
// splitting and corroborate quotes; remaining non-JSON slices stay separated so
// removed spans cannot fuse adjacent text into synthetic phrases.
func stripRejectedEmbeddedJSON(snap db.TrafficEvidenceSnapshot, message string) (chunks []string, rejected bool, note string, outputs []string) {
	lastCopy := 0
	for i := 0; i < len(message); {
		rel := strings.IndexByte(message[i:], '{')
		if rel < 0 {
			break
		}
		start := i + rel
		dec := json.NewDecoder(strings.NewReader(message[start:]))
		var raw json.RawMessage
		if err := dec.Decode(&raw); err == nil {
			end := start + int(dec.InputOffset())
			if end > start {
				span := normalizeEvidenceText(message[start:end])
				cl := classifyBoundBody(snap, boundBody{text: span})
				if cl.note != "" {
					if start > lastCopy {
						chunks = append(chunks, message[lastCopy:start])
					}
					lastCopy = end
					rejected = true
					note = cl.note
					outputs = append(outputs, cl.outputs...)
				}
				i = end
				continue
			}
		}
		// Unclosed or malformed '{...' tail: on callback paths classifyBoundBody
		// rejects any unreadable object via startsJSONObject; elsewhere check
		// cutBeacon directly (O(1) fail on non-JSON '{') before normalizing.
		if db.CallbackPath(snap.URL) || cutBeacon(message[start:]) {
			cl := classifyBoundBody(snap, boundBody{text: normalizeEvidenceText(message[start:]), truncated: true})
			if cl.note != "" {
				if start > lastCopy {
					chunks = append(chunks, message[lastCopy:start])
				}
				lastCopy = len(message)
				rejected = true
				note = cl.note
				outputs = append(outputs, cl.outputs...)
				break
			}
		}
		i = start + 1
	}
	if !rejected {
		return nil, false, "", nil
	}
	if lastCopy < len(message) {
		chunks = append(chunks, message[lastCopy:])
	}
	return chunks, true, note, outputs
}

// streamClaim judges each message like a body of its own: a receipt or a beacon
// can be one of many. The other messages can still corroborate a quote, each by
// itself: the lines between them are not words of the target.
func streamClaim(snap db.TrafficEvidenceSnapshot, messages []string) boundClaim {
	claim := boundClaim{restrictOutput: true}
	proves := func(text string) bool {
		cl := classifyBoundBody(snap, boundBody{text: text})
		if cl.note != "" {
			claim.note = cl.note
			claim.outputs = append(claim.outputs, cl.outputs...)
		}
		return cl.note == ""
	}
	appendNonJSONChunk := func(chunk string) {
		text := normalizeEvidenceText(chunk)
		if text == "" {
			return
		}
		if lines := strings.Split(chunk, "\n"); len(lines) > 1 {
			var rest []string
			rejectedLine := false
			for _, line := range lines {
				line = normalizeEvidenceText(line)
				if line == "" {
					continue
				}
				if proves(line) {
					rest = append(rest, line)
				} else {
					rejectedLine = true
				}
			}
			if rejectedLine {
				claim.outputs = append(claim.outputs, rest...)
				return
			}
		}
		if proves(text) {
			claim.outputs = append(claim.outputs, text)
		}
	}
	readable := false
	for _, message := range messages {
		text := normalizeEvidenceText(message)
		if text == "" || strings.HasPrefix(text, "hex:") {
			continue // the hex of a binary message would hide a receipt from the rule
		}
		readable = true
		if !proves(text) {
			continue
		}
		if !json.Valid([]byte(message)) {
			// Detect embedded (including multi-line and partial) JSON objects
			// before falling back to per-line checks, so a non-JSON prefix or
			// line cannot hide a receipt or telemetry beacon from classifyBoundBody.
			if chunks, rejected, note, outputs := stripRejectedEmbeddedJSON(snap, message); rejected {
				claim.note = note
				claim.outputs = append(claim.outputs, outputs...)
				for _, chunk := range chunks {
					appendNonJSONChunk(chunk)
				}
				continue
			}
			// The recorder splits an event stream at two line feeds only. With CRLF line
			// endings all its events are one message, a receipt and a beacon among them.
			if lines := strings.Split(message, "\n"); len(lines) > 1 {
				var rest []string
				for _, line := range lines {
					if line = normalizeEvidenceText(line); line == "" || proves(line) {
						rest = append(rest, line)
					}
				}
				if len(rest) < len(lines) {
					claim.outputs = append(claim.outputs, rest...)
					continue
				}
			}
		}
		claim.outputs = append(claim.outputs, text)
	}
	if !readable {
		claim.note = classifyBoundBody(snap, boundBody{}).note
	}
	return claim
}
