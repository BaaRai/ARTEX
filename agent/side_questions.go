package agent

import (
	"context"
	"strconv"
	"strings"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/artex/sidequestion"
)

func attachSideCapture(ctx context.Context, opts *agentcore.Options) (context.Context, error) {
	opts.Provider = withContextView(ctx, opts.Provider)
	if err := attachModelMetrics(opts); err != nil {
		return ctx, err
	}
	ri := RunInfoFrom(ctx)
	p := sidequestion.Parent{TaskID: ri.TaskID, ExplorationID: ri.ExplorationID, IntentID: ri.IntentID}
	if strings.HasPrefix(ri.SessionID, "conv-") {
		p.ConversationID, _ = strconv.ParseInt(strings.TrimPrefix(ri.SessionID, "conv-"), 10, 64)
	}
	if p.ConversationID == 0 && (p.TaskID == 0 || p.ExplorationID == 0) {
		return ctx, nil
	}
	ctx, opts.Deps = sidequestion.Attach(ctx, p, opts.Deps, opts.Provider)
	return ctx, nil
}
