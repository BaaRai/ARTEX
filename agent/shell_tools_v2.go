package agent

// queue_implant_job: the agent-facing half of C2 v2 — queue a typed job
// (exec / get_file / put_file / sleep / die) for an implant built through
// build_implant. The beacon takes it on its next checkin; list_implants shows
// the decoded result on the following checkin.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
)

// queueImplantJob queues a typed job for one of this task's implants.
func (t *ToolSet) queueImplantJob() actool.CoreTool {
	return writeTool(
		"queue_implant_job",
		"Queue a typed job for an implant built with build_implant (the beacon takes it on its next checkin; list_implants shows the decoded output after the checkin that follows).\n"+
			"kind: exec (run cmd), get_file (fetch path; the base64 content is archived in the C2 panel), put_file (write data — base64 content — to path), sleep (cmd = new interval seconds), die (stop the beacon and remove its persistence).\n"+
			"The beacon id is the implant_id from build_implant/list_implants (row_id also accepted). Only queue commands against in-scope hosts.",
		obj(map[string]any{
			"implant_id": str("the implant_id (beacon id) or row_id from build_implant/list_implants"),
			"kind":       str("exec, get_file, put_file, sleep or die (default exec)"),
			"cmd":        str("exec: the shell command; sleep: new interval in seconds"),
			"path":       str("get_file/put_file: absolute file path on the target"),
			"data":       str("put_file: file content, base64-encoded"),
		}, "implant_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("queue_implant_job is not enabled: task store is not initialized"), nil
			}
			taskID, err := t.taskIDOrErr()
			if err != nil {
				return actool.Errorf("queue_implant_job: " + err.Error()), nil
			}
			var a struct {
				ImplantID string `json:"implant_id"`
				Kind      string `json:"kind"`
				Cmd       string `json:"cmd"`
				Path      string `json:"path"`
				Data      string `json:"data"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			implants, err := t.ts.C2ImplantsOfTask(taskID)
			if err != nil {
				return actool.Errorf("queue_implant_job failed: " + err.Error()), nil
			}
			var row *db.C2Implant
			raw := strings.TrimSpace(a.ImplantID)
			for _, im := range implants {
				if im.ImplantID == raw || fmt.Sprintf("%d", im.ID) == raw {
					row = im
					break
				}
			}
			if row == nil {
				return actool.Errorf(fmt.Sprintf("no implant of this task matches %q; call list_implants for the ids", raw)), nil
			}
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			if kind == "" {
				kind = db.JobExec
			}
			job, err := t.ts.EnqueueC2JobKindFor(row.ID, kind, a.Cmd, a.Path, a.Data)
			if err != nil {
				return actool.Errorf("queue_implant_job failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"job_id": job.ID, "implant_id": row.ImplantID, "kind": job.Kind, "state": job.State,
			})
		},
	)
}
