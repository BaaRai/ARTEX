package server

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// streamMessageLine is the line before each message of a stream transcript
// (traffic.StreamTranscript): its number and the name of its event.
var streamMessageLine = regexp.MustCompile(`(?m)^#[0-9]+(?: .*)?\n`)

// streamMessages returns the messages of a bound WebSocket or SSE exchange, and nil
// for any other body.
func streamMessages(snap db.TrafficEvidenceSnapshot, body []byte) []string {
	ct := strings.ToLower(snap.ContentType)
	lines := streamMessageLine.FindAllIndex(body, -1)
	if ct != "websocket" && !strings.Contains(ct, "text/event-stream") || len(lines) == 0 || lines[0][0] != 0 {
		return nil
	}
	out := make([]string, len(lines))
	for i, line := range lines {
		end := len(body)
		if i+1 < len(lines) {
			end = lines[i+1][0]
		}
		out[i] = strings.TrimSpace(string(body[line[1]:end]))
	}
	return out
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
		// The recorder splits an event stream at two line feeds only. With CRLF line
		// endings all its events are one message, a receipt and a beacon among them.
		if lines := strings.Split(message, "\n"); len(lines) > 1 && !json.Valid([]byte(message)) {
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
		claim.outputs = append(claim.outputs, text)
	}
	if !readable {
		claim.note = classifyBoundBody(snap, boundBody{}).note
	}
	return claim
}
