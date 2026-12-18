package server

import (
	"context"
	"strconv"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/stealth"
)

// stealthContext attaches the task/conversation session key used by the
// stealth package's session profile rotation mode.
func stealthContext(ctx context.Context) context.Context {
	if scope, ok := intercept.TargetScopeFromContext(ctx); ok {
		if scope.TaskID != "" {
			return stealth.WithSession(ctx, "task:"+scope.TaskID)
		}
		if scope.ConversationID != 0 {
			return stealth.WithSession(ctx, "conv:"+strconv.FormatInt(scope.ConversationID, 10))
		}
	}
	return ctx
}
