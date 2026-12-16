package traffic

import (
	"bytes"
	"net/http"

	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/traffic/rewrite"
)

// maxObservedBody is how much of each decoded body an observer is handed.
const maxObservedBody = 64 << 10

// Observed is one exchange recorded for a task, as an observer receives it:
// the request the client sent and the response the target sent. The headers
// and the bodies are copies that belong to the observer. A body is its first
// maxObservedBody bytes, decoded when the proxy knows its Content-Encoding.
type Observed struct {
	ID         string // id of the recorded exchange
	TaskID     string
	Method     string
	URL        string
	Host       string // host of the URL, with its port when the URL names one
	Template   string // path of the URL with its variable parts folded
	Status     int
	ReqHeader  http.Header
	ReqBody    []byte
	RespHeader http.Header
	RespBody   []byte
}

// SetObserver installs fn, called once for each exchange recorded for a
// task, after the exchange is stored. nil removes it. fn runs on the capture
// path: it must return at once and never block.
//
// An exchange without a task is not observed. Neither is one whose original
// request was not kept, nor one a rewrite rule or hook changed: there the
// recorded request is not the request the target answered.
func (t *Traffic) SetObserver(fn func(Observed)) {
	if fn == nil {
		t.observer.Store(nil)
		return
	}
	t.observer.Store(&fn)
}

// observe hands a recorded exchange to the observer. id is "" when the
// exchange was not recorded.
func (t *Traffic) observe(id, taskID string, rq requestView, rs responseView, lines []rewrite.TraceLine) {
	fn := t.observer.Load()
	if fn == nil || id == "" || taskID == "" || rq.url == nil || rq.unavailable {
		return
	}
	if rewritten, _ := appliedRules(lines); rewritten {
		return
	}
	(*fn)(Observed{
		ID: id, TaskID: taskID, Method: rq.method, URL: rq.url.String(),
		Host: rq.url.Host, Template: db.TemplatePath(rq.url.EscapedPath()), Status: rs.status,
		ReqHeader: rq.header.Clone(), ReqBody: observedBody(rq.header, rq.body),
		RespHeader: rs.header.Clone(), RespBody: observedBody(rs.header, rs.body),
	})
}

// observedBody copies the first bytes of a body, decoded when it is compressed.
func observedBody(header http.Header, body []byte) []byte {
	if out, ok := decodeBody(header, body, maxObservedBody); ok {
		return out
	}
	return bytes.Clone(body[:min(len(body), maxObservedBody)])
}
