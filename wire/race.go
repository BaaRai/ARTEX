package wire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Race modes.
const (
	ModeLastByteH1     = "last_byte_h1"
	ModeH2SinglePacket = "h2_single_packet"
)

// RaceHTTPRequest describes a synchronized burst. Requests holds 2..32
// distinct requests released on one barrier. Single is the shortcut for Count
// identical copies of one request.
type RaceHTTPRequest struct {
	Requests []RawHTTPRequest `json:"requests,omitempty"`
	Single   *RawHTTPRequest  `json:"single,omitempty"`
	Count    int              `json:"count,omitempty"`
	Mode     string           `json:"mode,omitempty"`
}

// RaceHTTPResult is the compact race summary plus per-attempt details.
type RaceHTTPResult struct {
	Mode               string          `json:"mode"`
	Count              int             `json:"count"`
	StatusDistribution map[int]int     `json:"status_distribution"`
	HeaderSignatures   []string        `json:"header_signatures"`
	TimeWindowMS       int64           `json:"time_window_ms"`
	ExchangeIDs        []string        `json:"exchange_ids,omitempty"`
	Attempts           []RawHTTPResult `json:"attempts,omitempty"`
}

// ExpandRaceRequests resolves the requests/single shortcut into the exact
// 2..32 requests RaceHTTP will send.
func ExpandRaceRequests(req RaceHTTPRequest) ([]RawHTTPRequest, error) {
	return expandRaceRequests(req)
}

func expandRaceRequests(req RaceHTTPRequest) ([]RawHTTPRequest, error) {
	if len(req.Requests) > 0 && req.Single != nil {
		return nil, errors.New("race requests: pass either requests or single, not both")
	}
	if len(req.Requests) > 0 {
		if len(req.Requests) < 2 || len(req.Requests) > 32 {
			return nil, fmt.Errorf("race requests must contain 2..32 requests, got %d", len(req.Requests))
		}
		return append([]RawHTTPRequest(nil), req.Requests...), nil
	}
	if req.Single == nil {
		return nil, errors.New("race requests: requests or single is required")
	}
	n := req.Count
	if n == 0 {
		n = 2
	}
	if n < 2 || n > 32 {
		return nil, fmt.Errorf("race count must be 2..32, got %d", n)
	}
	out := make([]RawHTTPRequest, n)
	for i := range out {
		out[i] = *req.Single
	}
	return out, nil
}

// RaceHTTP releases 2..32 requests together. In last_byte_h1 each request is
// sent up to its penultimate byte on its own pre-connected socket (TCP_NODELAY
// and TLS handshake done), then all last bytes are written at the barrier. In
// h2_single_packet all requests share one TLS/HTTP2 connection; initial frames
// carry no END_STREAM and all final END_STREAM frames are written in one Write.
func RaceHTTP(ctx context.Context, req RaceHTTPRequest, dial DialContext) (RaceHTTPResult, error) {
	requests, err := expandRaceRequests(req)
	if err != nil {
		return RaceHTTPResult{}, err
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = ModeLastByteH1
	}
	switch mode {
	case ModeLastByteH1:
		return raceLastByteH1(ctx, requests, dial)
	case ModeH2SinglePacket:
		return raceH2SinglePacket(ctx, requests, dial)
	default:
		return RaceHTTPResult{}, fmt.Errorf("unknown race mode %q (use %s or %s)", mode, ModeLastByteH1, ModeH2SinglePacket)
	}
}

type h1Prepared struct {
	req     RawHTTPRequest
	conn    net.Conn
	head    []byte
	body    []byte
	last    []byte
	timeout time.Duration
}

func raceLastByteH1(ctx context.Context, requests []RawHTTPRequest, dial DialContext) (RaceHTTPResult, error) {
	prepared := make([]h1Prepared, len(requests))
	cleanup := func() {
		for i := range prepared {
			if prepared[i].conn != nil {
				_ = prepared[i].conn.Close()
			}
		}
	}
	for i, r := range requests {
		head, body, ti, err := r.BuildRequest()
		if err != nil {
			cleanup()
			return RaceHTTPResult{}, fmt.Errorf("request %d: %w", i, err)
		}
		full := make([]byte, 0, len(head)+len(body))
		full = append(full, head...)
		full = append(full, body...)
		if len(full) < 1 {
			cleanup()
			return RaceHTTPResult{}, fmt.Errorf("request %d assembled to an empty request", i)
		}
		timeout := timeoutDuration(r)
		conn, err := dialRaw(ctx, r, ti, dial, "http/1.1")
		if err != nil {
			cleanup()
			return RaceHTTPResult{}, fmt.Errorf("request %d: %w", i, err)
		}
		prepared[i] = h1Prepared{
			req: r, conn: conn, head: append([]byte(nil), head...), body: append([]byte(nil), body...),
			last: full[len(full)-1:], timeout: timeout,
		}
		deadline := time.Now().Add(timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetDeadline(deadline)
		if err := writeAll(conn, full[:len(full)-1]); err != nil {
			cleanup()
			return RaceHTTPResult{}, fmt.Errorf("request %d pre-write: %w", i, err)
		}
	}

	release := make(chan struct{})
	results := make([]RawHTTPResult, len(prepared))
	sent := make([]time.Time, len(prepared))
	var wg sync.WaitGroup
	for i := range prepared {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := &prepared[i]
			defer p.conn.Close()
			<-release
			sent[i] = time.Now()
			if _, err := p.conn.Write(p.last); err != nil {
				results[i] = RawHTTPResult{
					RequestHead: p.head, RequestBody: p.body, Error: fmt.Sprintf("final write: %v", err),
				}
				return
			}
			closeWrite(p.conn)
			_ = p.conn.SetReadDeadline(time.Now().Add(p.timeout))
			res, err := readRawResponse(p.conn, requestMethod(p.req.Method))
			res.RequestHead = p.head
			res.RequestBody = p.body
			res.DurationMS = time.Since(sent[i]).Milliseconds()
			if err != nil {
				res.Error = err.Error()
			}
			results[i] = res
		}(i)
	}
	close(release)
	wg.Wait()

	summary := buildRaceSummary(ModeLastByteH1, results)
	minSent, maxSent := time.Time{}, time.Time{}
	for _, t := range sent {
		if t.IsZero() {
			continue
		}
		if minSent.IsZero() || t.Before(minSent) {
			minSent = t
		}
		if maxSent.IsZero() || t.After(maxSent) {
			maxSent = t
		}
	}
	if !minSent.IsZero() {
		summary.TimeWindowMS = maxSent.Sub(minSent).Milliseconds()
	}
	return summary, nil
}

func raceH2SinglePacket(ctx context.Context, requests []RawHTTPRequest, dial DialContext) (RaceHTTPResult, error) {
	type h2Req struct {
		req       RawHTTPRequest
		ti        targetInfo
		method    string
		authority string
		head      []byte
		body      []byte
		headers   []hpack.HeaderField
		streamID  uint32
	}
	reqs := make([]h2Req, len(requests))
	var firstAuthority string
	for i, r := range requests {
		ti, u, err := parseRequestURL(r.URL)
		if err != nil {
			return RaceHTTPResult{}, fmt.Errorf("request %d: %w", i, err)
		}
		if ti.scheme != "https" {
			return RaceHTTPResult{}, fmt.Errorf("h2_single_packet requires https for request %d; use last_byte_h1 for plaintext", i)
		}
		authority := ti.scheme + "://" + net.JoinHostPort(strings.ToLower(ti.host), strconv.Itoa(ti.port))
		if i == 0 {
			firstAuthority = authority
		} else if authority != firstAuthority {
			return RaceHTTPResult{}, fmt.Errorf("h2_single_packet requires all requests to share one scheme://host:port (got %s and %s); use last_byte_h1 for heterogeneous endpoints", firstAuthority, authority)
		}
		method := requestMethod(r.Method)
		if !validToken(method) {
			return RaceHTTPResult{}, fmt.Errorf("request %d: invalid method %q", i, r.Method)
		}
		fields := make([]hpack.HeaderField, 0, 4+len(r.Headers))
		fields = append(fields,
			hpack.HeaderField{Name: ":method", Value: method},
			hpack.HeaderField{Name: ":scheme", Value: ti.scheme},
			hpack.HeaderField{Name: ":authority", Value: u.Host},
			hpack.HeaderField{Name: ":path", Value: ti.path},
		)
		var hb bytes.Buffer
		fmt.Fprintf(&hb, "%s %s HTTP/2\r\n", method, ti.path)
		for _, h := range r.Headers {
			name := strings.TrimSpace(h.Name)
			if !validToken(name) {
				return RaceHTTPResult{}, fmt.Errorf("request %d: invalid header name %q", i, h.Name)
			}
			if !validHeaderText(h.Value) {
				return RaceHTTPResult{}, fmt.Errorf("request %d: header %s contains a line break", i, name)
			}
			lname := strings.ToLower(name)
			if lname == "host" {
				if !strings.EqualFold(strings.TrimSpace(h.Value), u.Host) {
					return RaceHTTPResult{}, fmt.Errorf("request %d: Host header %q differs from URL authority %q", i, h.Value, u.Host)
				}
				continue
			}
			switch lname {
			case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
				return RaceHTTPResult{}, fmt.Errorf("request %d: header %s is not valid in HTTP/2; use last_byte_h1", i, name)
			case "te":
				if !strings.EqualFold(strings.TrimSpace(h.Value), "trailers") {
					return RaceHTTPResult{}, fmt.Errorf("request %d: TE header %q is not valid in HTTP/2; use last_byte_h1", i, h.Value)
				}
			}
			fmt.Fprintf(&hb, "%s: %s\r\n", name, h.Value)
			fields = append(fields, hpack.HeaderField{Name: lname, Value: h.Value})
		}
		hb.WriteString("\r\n")
		body := append([]byte(nil), r.Body...)
		reqs[i] = h2Req{
			req: r, ti: ti, method: method, authority: u.Host, head: append([]byte(nil), hb.Bytes()...), body: body,
			headers: fields, streamID: uint32(2*i + 1),
		}
	}

	conn, err := dialRaw(ctx, reqs[0].req, reqs[0].ti, dial, "h2")
	if err != nil {
		return RaceHTTPResult{}, err
	}
	defer conn.Close()
	if tc, ok := conn.(*tls.Conn); ok {
		if got := tc.ConnectionState().NegotiatedProtocol; got != "h2" {
			return RaceHTTPResult{}, fmt.Errorf("server did not negotiate HTTP/2 (ALPN %q)", got)
		}
	}
	timeout := timeoutDuration(reqs[0].req)
	for _, r := range reqs[1:] {
		if t := timeoutDuration(r.req); t > timeout {
			timeout = t
		}
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	var initBuf bytes.Buffer
	initBuf.WriteString(http2.ClientPreface)
	initFramer := http2.NewFramer(&initBuf, nil)
	if err := initFramer.WriteSettings(); err != nil {
		return RaceHTTPResult{}, fmt.Errorf("h2 settings: %w", err)
	}
	var hpackBuf bytes.Buffer
	enc := hpack.NewEncoder(&hpackBuf)
	for i := range reqs {
		hpackBuf.Reset()
		for _, f := range reqs[i].headers {
			if err := enc.WriteField(f); err != nil {
				return RaceHTTPResult{}, fmt.Errorf("h2 header encode: %w", err)
			}
		}
		block := append([]byte(nil), hpackBuf.Bytes()...)
		if err := initFramer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: reqs[i].streamID, BlockFragment: block, EndHeaders: true,
		}); err != nil {
			return RaceHTTPResult{}, fmt.Errorf("h2 headers: %w", err)
		}
		for off := 0; off < len(reqs[i].body); {
			end := off + 16384
			if end > len(reqs[i].body) {
				end = len(reqs[i].body)
			}
			if err := initFramer.WriteData(reqs[i].streamID, false, reqs[i].body[off:end]); err != nil {
				return RaceHTTPResult{}, fmt.Errorf("h2 initial data: %w", err)
			}
			off = end
		}
	}
	var finalBuf bytes.Buffer
	finalFramer := http2.NewFramer(&finalBuf, nil)
	for i := range reqs {
		if err := finalFramer.WriteData(reqs[i].streamID, true, nil); err != nil {
			return RaceHTTPResult{}, fmt.Errorf("h2 final frame: %w", err)
		}
	}
	if _, err := conn.Write(initBuf.Bytes()); err != nil {
		return RaceHTTPResult{}, fmt.Errorf("h2 initial frames: %w", err)
	}
	release := make(chan struct{})
	close(release)
	<-release
	sendStart := time.Now()
	n, err := conn.Write(finalBuf.Bytes())
	if err != nil {
		return RaceHTTPResult{}, fmt.Errorf("h2 final frames write: %w", err)
	}
	if n != finalBuf.Len() {
		return RaceHTTPResult{}, fmt.Errorf("h2 final frames short write: %d of %d bytes", n, finalBuf.Len())
	}

	results := make([]RawHTTPResult, len(reqs))
	for i := range reqs {
		results[i] = RawHTTPResult{
			RequestHead: append([]byte(nil), reqs[i].head...),
			RequestBody: append([]byte(nil), reqs[i].body...),
		}
	}
	type streamState struct {
		idx    int
		status int
		body   []byte
		hdrs   []Header
		done   bool
		err    string
	}
	byStream := make(map[uint32]*streamState, len(reqs))
	for i := range reqs {
		byStream[reqs[i].streamID] = &streamState{idx: i}
	}
	reader := bufio.NewReader(conn)
	fr := http2.NewFramer(nil, reader)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	fr.MaxHeaderListSize = 1 << 20
	remaining := len(reqs)
	for remaining > 0 {
		frame, err := fr.ReadFrame()
		if err != nil {
			for _, st := range byStream {
				if !st.done {
					st.done = true
					st.err = fmt.Sprintf("reading HTTP/2 response: %v", err)
					remaining--
				}
			}
			break
		}
		switch f := frame.(type) {
		case *http2.MetaHeadersFrame:
			st := byStream[f.Header().StreamID]
			if st == nil {
				continue
			}
			if code := f.PseudoValue("status"); code != "" {
				if v, err := strconv.Atoi(code); err == nil {
					st.status = v
				}
			}
			for _, hf := range f.RegularFields() {
				st.hdrs = append(st.hdrs, Header{Name: hf.Name, Value: hf.Value})
			}
			if f.StreamEnded() && !st.done {
				st.done = true
				remaining--
			}
		case *http2.DataFrame:
			st := byStream[f.Header().StreamID]
			if st == nil {
				continue
			}
			st.body = append(st.body, f.Data()...)
			if f.StreamEnded() && !st.done {
				st.done = true
				remaining--
			}
		case *http2.RSTStreamFrame:
			st := byStream[f.Header().StreamID]
			if st != nil && !st.done {
				st.done = true
				st.err = fmt.Sprintf("stream reset: %v", f.ErrCode)
				remaining--
			}
		case *http2.GoAwayFrame:
			for _, st := range byStream {
				if !st.done {
					st.done = true
					st.err = fmt.Sprintf("GOAWAY: %v", f.ErrCode)
					remaining--
				}
			}
		}
	}
	for _, st := range byStream {
		res := &results[st.idx]
		res.StatusCode = st.status
		res.StatusLine = fmt.Sprintf("HTTP/2 %d", st.status)
		res.Headers = st.hdrs
		res.Body = append([]byte(nil), st.body...)
		res.ResponseBody = append([]byte(nil), st.body...)
		var rh bytes.Buffer
		fmt.Fprintf(&rh, "HTTP/2 %d\r\n", st.status)
		for _, h := range st.hdrs {
			fmt.Fprintf(&rh, "%s: %s\r\n", h.Name, h.Value)
		}
		rh.WriteString("\r\n")
		res.ResponseHead = rh.Bytes()
		res.DurationMS = time.Since(sendStart).Milliseconds()
		res.Error = st.err
		if st.err != "" {
			res.Truncated = true
		}
	}
	summary := buildRaceSummary(ModeH2SinglePacket, results)
	summary.TimeWindowMS = time.Since(sendStart).Milliseconds()
	return summary, nil
}

func buildRaceSummary(mode string, attempts []RawHTTPResult) RaceHTTPResult {
	out := RaceHTTPResult{
		Mode: mode, Count: len(attempts), Attempts: attempts,
		StatusDistribution: map[int]int{},
	}
	sigs := map[string]struct{}{}
	for _, a := range attempts {
		out.StatusDistribution[a.StatusCode]++
		names := make([]string, 0, len(a.Headers))
		seen := map[string]struct{}{}
		for _, h := range a.Headers {
			name := strings.ToLower(strings.TrimSpace(h.Name))
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
		}
		sort.Strings(names)
		sig := fmt.Sprintf("%d|%s", a.StatusCode, strings.Join(names, ","))
		sigs[sig] = struct{}{}
	}
	for s := range sigs {
		out.HeaderSignatures = append(out.HeaderSignatures, s)
	}
	sort.Strings(out.HeaderSignatures)
	return out
}
