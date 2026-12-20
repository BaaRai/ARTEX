package agent

import (
	"context"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// BashLoopSession is the per-call handle the worker receives when a Bash tool
// call starts. Finish unregisters the call and returns the proxy's preemption
// digest, or "" when the call was not preempted.
type BashLoopSession struct {
	Finish func() string
}

// BashLoopHooks connects a Bash tool call to the recording proxy's active-call
// tracker. Begin receives the task id and a cancel callback for the command's
// own context; canceling it never cancels the worker's work context.
type BashLoopHooks struct {
	Begin func(taskID string, cancel func()) BashLoopSession
}

type bashLoopHooksKey struct{}

// WithBashLoopHooks attaches the proxy's Bash loop hooks to ctx.
func WithBashLoopHooks(ctx context.Context, h BashLoopHooks) context.Context {
	if h.Begin == nil {
		return ctx
	}
	return context.WithValue(ctx, bashLoopHooksKey{}, h)
}

func bashLoopHooksFrom(ctx context.Context) (BashLoopHooks, bool) {
	if ctx == nil {
		return BashLoopHooks{}, false
	}
	h, ok := ctx.Value(bashLoopHooksKey{}).(BashLoopHooks)
	return h, ok && h.Begin != nil
}

func bashLoopTaskID(ctx context.Context) string {
	if info, ok := SandboxRunInfoFromContext(ctx); ok && strings.TrimSpace(info.TaskID) != "" {
		return strings.TrimSpace(info.TaskID)
	}
	if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
		return strconv.FormatInt(ri.TaskID, 10)
	}
	return ""
}

func appendBashLoopDigest(res actool.Result, digest string) actool.Result {
	digest = strings.TrimSpace(digest)
	if digest == "" {
		return res
	}
	res.Content = append(res.Content, llm.TextBlock("\n\n"+digest))
	return res
}
