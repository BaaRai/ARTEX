package traffic

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

// maxObservedBody is how much of each decoded body an observer is handed.
const maxObservedBody = 64 << 10

// Observed is one exchange recorded for a task, as an observer receives it:
// the request the client sent and the response the target sent. The headers
// and the bodies are copies that belong to the observer. A body is its first
// maxObservedBody bytes, decoded when the proxy knows its Content-Encoding.
type Observed struct {
	ID                string // id of the recorded exchange
	TaskID            string
	Method            string
	URL               string
	Host              string // host of the URL, with its port when the URL names one
	Template          string // path of the URL with its variable parts folded
	Status            int
	ReqHeader         http.Header
	ReqBody           []byte
	RespHeader        http.Header
	RespBody          []byte
	RespBodyTruncated bool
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
// AddObserver adds an observer without replacing the primary one. It runs on
// the capture path after the primary observer and must return at once and
// never block. Passing nil does nothing.
func (t *Traffic) AddObserver(fn func(Observed)) {
	if fn == nil {
		return
	}
	t.observerMu.Lock()
	t.extraObservers = append(t.extraObservers, fn)
	t.observerMu.Unlock()
}

// AddTransportObserver adds an observer for task-attributed transport failures
// that produced no HTTP response (for example a wire tool dial/read error). It
// runs on the capture path and must return at once and never block.
func (t *Traffic) AddTransportObserver(fn func(Observed)) {
	if fn == nil {
		return
	}
	t.observerMu.Lock()
	t.transportObservers = append(t.transportObservers, fn)
	t.observerMu.Unlock()
}

// ObserveTransportError notifies transport observers of a request that failed
// without any response bytes. Nothing is stored, so the failure never counts
// as recorded traffic or coverage evidence.
func (t *Traffic) ObserveTransportError(taskID, method, rawURL string) {
	if t == nil {
		return
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return
	}
	method = strings.TrimSpace(method)
	if method == "" {
		method = "GET"
	}
	o := Observed{
		TaskID: taskID, Method: method, URL: u.String(), Host: u.Host,
		Template: db.TemplatePath(u.EscapedPath()), Status: 0,
	}
	t.observerMu.Lock()
	observers := append([]func(Observed){}, t.transportObservers...)
	t.observerMu.Unlock()
	for _, fn := range observers {
		fn(o)
	}
}

func (t *Traffic) observe(id, taskID string, rq requestView, rs responseView, lines []rewrite.TraceLine) {
	if id == "" || taskID == "" || rq.url == nil || rq.unavailable {
		return
	}
	if rewritten, _ := appliedRules(lines); rewritten {
		return
	}
	makeObserved := func() Observed {
		respBody, respTruncated := observedBodyWithTruncation(rs.header, rs.body)
		return Observed{
			ID: id, TaskID: taskID, Method: rq.method, URL: rq.url.String(),
			Host: rq.url.Host, Template: db.TemplatePath(rq.url.EscapedPath()), Status: rs.status,
			ReqHeader: reqHeaderClone(rq.header), ReqBody: observedBody(rq.header, rq.body),
			RespHeader: respHeaderClone(rs.header), RespBody: respBody, RespBodyTruncated: respTruncated,
		}
	}
	if fn := t.observer.Load(); fn != nil {
		(*fn)(makeObserved())
	}
	t.observerMu.Lock()
	extra := append([]func(Observed){}, t.extraObservers...)
	t.observerMu.Unlock()
	for _, fn := range extra {
		fn(makeObserved())
	}
}

func reqHeaderClone(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	return h.Clone()
}

func respHeaderClone(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	return h.Clone()
}

// observedBody copies the first bytes of a body, decoded when it is compressed.
func observedBody(header http.Header, body []byte) []byte {
	out, _ := observedBodyWithTruncation(header, body)
	return out
}

func observedBodyWithTruncation(header http.Header, body []byte) ([]byte, bool) {
	if out, ok := decodeBody(header, body, maxObservedBody+1); ok {
		if len(out) > maxObservedBody {
			return out[:maxObservedBody], true
		}
		return out, false
	}
	if len(body) > maxObservedBody {
		return bytes.Clone(body[:maxObservedBody]), true
	}
	return bytes.Clone(body), false
}
