package server

import (
	"context"
	"encoding/json"
	"log"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type toolUsageRecorder interface {
	InsertToolUsage(*db.ToolUsage) error
	RecordToolExecution(key string, success bool, errMsg string) error
}

// meteredTool records one row immediately before a catalog tool is invoked. It
// embeds the resolved tool so schema overrides, defaults and permission behavior
// remain unchanged.
type meteredTool struct {
	actool.CoreTool
	recorder toolUsageRecorder
	toolKey  string
	agentKey string
	ri       agent.RunInfo
}

func meterTool(t actool.CoreTool, recorder toolUsageRecorder, toolKey, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if recorder == nil {
		return t
	}
	return &meteredTool{CoreTool: t, recorder: recorder, toolKey: toolKey, agentKey: agentKey, ri: ri}
}

// AcceptsRawInput forwards the resolved tool's opt-out of the harness schema
// check; the embedded interface alone would hide it from the harness's type
// assertion.
func (m *meteredTool) AcceptsRawInput() bool {
	r, ok := m.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (m *meteredTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if err := m.recorder.InsertToolUsage(&db.ToolUsage{
		ToolKey:       m.toolKey,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
	}); err != nil {
		log.Printf("[toolusage] insert %s: %v", m.toolKey, err)
	}
	res, err := m.CoreTool.Call(ctx, input, tc)
	// Registry execution telemetry (spec P0.3): record the outcome of each
	// completed call so exec_count / error_count / last_success_at / last_error
	// reflect real usage. A tool-level failure (res.IsError) counts as an error
	// even when the Go error is nil. Telemetry failures are logged and never
	// replace or affect the tool result.
	success := err == nil && !res.IsError
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	} else if res.IsError {
		errMsg = res.Flatten()
	}
	if rerr := m.recorder.RecordToolExecution(m.toolKey, success, errMsg); rerr != nil {
		log.Printf("[toolregistry] record exec %s: %v", m.toolKey, rerr)
	}
	return res, err
}
