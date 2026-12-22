package traffic

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ReplayExchange is one deliberately recorded exploit-replay exchange. Unlike
// ExternalExchange, request and response heads retain every serialized header
// occurrence, including repeated Cookie, Set-Cookie and challenge headers. TaskID comes from
// the server-derived run context, never from replay input. Actor/session/template
// ownership remains process-local in the replay registry.
type ReplayExchange struct {
	TaskID      int64
	Method      string
	URL         string
	Status      int
	ContentType string
	ReqHead     string
	RespHead    string
	Request     []byte
	Response    []byte
	RequestLen  int
	ResponseLen int
}

// RecordReplay stores one completed replay through the existing spill/blob/index
// path and returns its exchange ID. It is intentionally a recorder only: the
// caller must already have authorized and sent the request. No policy, target-gate
// or network exemption is provided by this capability.
func (t *Traffic) RecordReplay(e ReplayExchange) (string, error) {
	if t == nil || t.db == nil {
		return "", fmt.Errorf("traffic recording store unavailable")
	}
	if e.TaskID <= 0 {
		return "", fmt.Errorf("replay evidence requires an owning task")
	}
	u, err := url.Parse(e.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("invalid replay URL")
	}
	method := strings.ToUpper(strings.TrimSpace(e.Method))
	if method == "" {
		return "", fmt.Errorf("empty replay method")
	}
	status := e.Status
	if status < 100 || status > 999 {
		return "", fmt.Errorf("invalid replay response status")
	}
	reqLen, respLen := e.RequestLen, e.ResponseLen
	if reqLen == 0 {
		reqLen = len(e.Request)
	}
	if respLen == 0 {
		respLen = len(e.Response)
	}

	t.wmu.Lock()
	defer t.wmu.Unlock()
	reqB := t.spill(e.Request, replayHeaderValue(e.ReqHead, "Content-Type"))
	respB := t.spill(e.Response, e.ContentType)
	if reqB.err != nil {
		return "", fmt.Errorf("spilling request body: %w", reqB.err)
	}
	if respB.err != nil {
		return "", fmt.Errorf("spilling response body: %w", respB.err)
	}
	now := time.Now()
	id := t.newExchangeID(now)
	if err := t.insertExchangeForTask(id, now.Unix(), u.Hostname(), method, db.TemplatePath(u.EscapedPath()), u.String(), status, e.ContentType,
		reqLen, respLen, e.ReqHead, reqB, e.RespHead, respB, strconv.FormatInt(e.TaskID, 10)); err != nil {
		return "", fmt.Errorf("record replay exchange: %w", err)
	}
	return id, nil
}

// replayHeaderValue reads only linear stored heads produced by the replay client.
// It never unfolds legacy headers and is used solely to choose spill/index handling.
func replayHeaderValue(head, name string) string {
	for _, line := range strings.Split(head, "\n") {
		line = strings.TrimSuffix(line, "\r")
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
