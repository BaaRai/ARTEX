package llmreplay

import (
	"io"
	"net/http"
	"strconv"
	"time"
)

// Scripted faults. A fault is a step like any other: it takes the next step
// of its lane, so the request that follows a fault gets the step after it.
// That is how a script says "429 twice, then answer".

func init() { faultServe = serveFault }

// truncatedFiller is the answer a truncate_stream fault starts to send. A
// fault carries no answer of its own; the filler gives the stream committed
// content to cut.
const truncatedFiller = "truncated"

func serveFault(c *call, f *Fault) {
	switch f.Kind {
	case "http_status":
		c.record(c.lane, c.step, f.Status, f.Kind, nil)
		h := c.w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		if f.RetryAfterS != nil {
			h.Set("Retry-After", strconv.Itoa(*f.RetryAfterS))
		}
		c.w.WriteHeader(f.Status)
		if _, err := io.WriteString(c.w, f.Body); err != nil {
			c.writeFailed()
		}
	case "stall":
		// Hold the response without a byte. When the hold ends the
		// connection is dropped; a client with a shorter timeout gives up first.
		c.record(c.lane, c.step, 0, f.Kind, nil)
		t := time.NewTimer(time.Duration(f.MS) * time.Millisecond)
		defer t.Stop()
		select {
		case <-t.C:
			abort()
		case <-c.r.Context().Done():
		case <-c.s.done:
		}
	case "reset":
		c.record(c.lane, c.step, 0, f.Kind, nil)
		abort()
	case "truncate_stream":
		c.record(c.lane, c.step, http.StatusOK, f.Kind, nil)
		cut := 0
		if f.AfterEvents != nil {
			cut = *f.AfterEvents
		}
		c.answer(&answer{text: truncatedFiller, stop: "end_turn", tag: c.tag}, cut)
		// The connection is dropped even when the filler was shorter than the
		// cut: the response never ends cleanly.
		abort()
	case "empty":
		c.record(c.lane, c.step, http.StatusOK, f.Kind, nil)
		c.answer(&answer{stop: "end_turn", tag: c.tag}, -1)
	case "malformed":
		c.record(c.lane, c.step, http.StatusOK, f.Kind, nil)
		if err := c.ops.malformed(c.w, c.ri); err != nil {
			c.writeFailed()
		}
	default:
		c.renderFailed(c.lane, c.step, "unknown fault kind")
	}
}

func (c *call) writeFailed() { c.s.tally(func(n *Counts) { n.WriteErrors++ }) }
