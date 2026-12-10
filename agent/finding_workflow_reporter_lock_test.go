package agent

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestFindingWorkflowStripsExecutionAndProbingToolsFromReporter(t *testing.T) {
	prevBinding := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(prevBinding) })

	for _, bindingOn := range []bool{false, true} {
		name := "binding_off"
		if bindingOn {
			name = "binding_on"
		}
		t.Run(name, func(t *testing.T) {
			SetFindingTrafficBindingEnabled(func() bool { return bindingOn })
			all := []actool.CoreTool{
				dummyTool("Bash"),
				dummyTool("WebFetch"),
				dummyTool("WebSearch"),
				dummyTool("web_search"),
				dummyTool("shell_open"),
				dummyTool("shell_send"),
				dummyTool("shell_read"),
				dummyTool("shell_close"),
				dummyTool("shell_list"),
				dummyTool("get_finding_traffic"),
				dummyTool("update_finding_report"),
			}

			reporterTools, _ := findingWorkflowTools("reporter", all)
			gotReporter := map[string]bool{}
			for _, tl := range reporterTools {
				gotReporter[tl.Name()] = true
			}
			for forbidden := range reporterForbiddenTools {
				if gotReporter[forbidden] {
					t.Errorf("reporter must not receive %q (bindingOn=%v)", forbidden, bindingOn)
				}
			}
			if !gotReporter["get_finding_traffic"] || !gotReporter["update_finding_report"] {
				t.Errorf("reporter lost evidence/reporting tools: %+v", gotReporter)
			}

			workerTools, _ := findingWorkflowTools("worker", all)
			gotWorker := map[string]bool{}
			for _, tl := range workerTools {
				gotWorker[tl.Name()] = true
			}
			for _, keep := range []string{"Bash", "WebFetch", "shell_open"} {
				if !gotWorker[keep] {
					t.Errorf("worker should keep %q (bindingOn=%v)", keep, bindingOn)
				}
			}
		})
	}
}
