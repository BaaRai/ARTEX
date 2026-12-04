package server

import (
	"context"
	"errors"
	"log"
	"net"
	"strings"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/llmmeta"
	"github.com/mkilijanek/artex/llmrec"
)

// The model call of the detection engine (issue #94, one prompt, one answer). It gives the model no tools: the
// request has no tool schema, so the only thing the call can reach is the provider endpoint of the resolved
// profile. Metering goes through the same recorder as every other call, under the purpose "detection".

const (
	detectionWorkerLane       = "detector"
	detectionCallTimeoutDef   = 120 * time.Second
	detectionMaxTokensReason  = 4096
	detectionMaxTokensSynth   = 12288
	detectionStopMaxTokens    = "max_tokens"
	detectionCallPurposeLabel = "detection"
)

// detectionFailure is a failure that ends a run with an end code.
type detectionFailure struct{ code string }

func (f *detectionFailure) Error() string { return "detection run failed: " + f.code }

func failure(code string) error { return &detectionFailure{code: code} }

func failureCode(err error) (string, bool) {
	var f *detectionFailure
	if errors.As(err, &f) {
		return f.code, true
	}
	return "", false
}

// errDetectionStopped ends a worker quietly: the run was stopped, deleted or the server is shutting down.
var errDetectionStopped = errors.New("detection run stopped")

// detectionAnswer is the text of one model answer.
type detectionAnswer struct {
	Text   string
	Stop   string
	CallID string
}

// detectionCall is one model request of a run.
type detectionCall struct {
	profileID int64
	taskID    string // the finding's task, or "" when the finding has none
	round     int
	maxTokens int
	system    string
	user      string
}

// complete makes one model call. The provider is resolved on every call, so a profile saved between two steps is
// used by the second. Errors are classified without ever carrying provider or model text.
func (e *detectionEngine) complete(ctx context.Context, c detectionCall) (detectionAnswer, error) {
	prov, cfg, ok := e.providerFor(c.profileID)
	if !ok || prov == nil {
		return detectionAnswer{}, failure("no_profile")
	}
	if proxyIsRecording(cfg.Proxy, e.recordingProxy()) {
		return detectionAnswer{}, failure("profile_proxy_refused")
	}
	maxTokens := c.maxTokens
	if cfg.MaxTokens > 0 && cfg.MaxTokens < maxTokens {
		maxTokens = cfg.MaxTokens
	}
	ctx = llmrec.WithTaskID(ctx, c.taskID)
	ctx = llmrec.WithWorker(ctx, detectionWorkerLane)
	ctx = llmmeta.WithCall(ctx, detectionCallPurposeLabel, c.round)
	callID := llmmeta.From(ctx).ID
	temp := 0.0
	req := llm.CompletionRequest{
		System:      []string{c.system},
		Messages:    []llm.Message{llm.UserText(c.user)},
		Tools:       nil, // no tools, by design
		MaxTokens:   maxTokens,
		Temperature: &temp,
		Thinking:    "disabled",
	}
	cctx, cancel := context.WithTimeout(ctx, e.callTimeout)
	defer cancel()
	var text, stop string
	var err error
	if cfg.Stream {
		text, stop, err = collectStream(cctx, prov, req)
	} else {
		var msg llm.Message
		msg, stop, _, err = prov.Complete(cctx, req)
		text = msg.Text()
	}
	if err != nil {
		if ctx.Err() != nil { // the run's own context ended (stop, shutdown or the run timeout)
			return detectionAnswer{}, ctx.Err()
		}
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return detectionAnswer{}, failure("model_timeout")
		}
		// The provider's text is not logged: it can echo the request.
		log.Printf("[detect] model call failed code=provider_error round=%d", c.round)
		return detectionAnswer{}, failure("provider_error")
	}
	return detectionAnswer{Text: text, Stop: stop, CallID: callID}, nil
}

func collectStream(ctx context.Context, prov llm.Provider, req llm.CompletionRequest) (text, stop string, err error) {
	var sb strings.Builder
	for ev, e := range prov.Stream(ctx, req) {
		if e != nil {
			return "", "", e
		}
		switch ev.Type {
		case llm.SETextDelta:
			sb.WriteString(ev.Text)
		case llm.SEMessageDelta:
			if ev.StopReason != "" {
				stop = ev.StopReason
			}
		}
	}
	return sb.String(), stop, nil
}

// proxyIsRecording reports whether a profile's outbound proxy is the traffic recording proxy. Such a profile is
// refused: the engine's prompts and rules would otherwise be stored in the traffic store that workers read
// (rule 5). Loopback names and the unspecified address are treated as one host.
func proxyIsRecording(profileProxy, recording string) bool {
	profileProxy, recording = strings.TrimSpace(profileProxy), strings.TrimSpace(recording)
	if profileProxy == "" || recording == "" {
		return false
	}
	ph, pp := splitProxy(profileProxy)
	rh, rp := splitProxy(recording)
	return ph != "" && pp == rp && ph == rh
}

func splitProxy(v string) (host, port string) {
	scheme := ""
	if i := strings.Index(v, "://"); i >= 0 {
		scheme, v = strings.ToLower(v[:i]), v[i+3:]
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndex(v, "@"); i >= 0 {
		v = v[i+1:]
	}
	h, p, err := net.SplitHostPort(v)
	if err != nil {
		h, p = strings.Trim(v, "[]"), ""
	}
	if p == "" {
		switch scheme {
		case "https":
			p = "443"
		case "socks5", "socks5h":
			p = "1080"
		default:
			p = "80"
		}
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	switch h {
	case "", "localhost", "127.0.0.1", "::1", "0.0.0.0", "::":
		h = "loopback"
	}
	return h, p
}
