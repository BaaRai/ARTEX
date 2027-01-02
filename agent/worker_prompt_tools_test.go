package agent

import (
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestWorkerPromptNamesOnlyWorkerTools guards #2595: the worker prompt, its
// worker-visible finding guidance, and worker tool descriptions must not point
// at list_task_findings (orchestration/reporter only) or list_facts
// (planner/main only), because those tools are not in ToolSet.WorkerTools().
func TestWorkerPromptNamesOnlyWorkerTools(t *testing.T) {
	ts := NewToolSet(nil, "")
	tools := ts.WorkerTools()
	names := map[string]bool{}
	for _, tool := range tools {
		names[tool.Name()] = true
	}
	for _, want := range []string{"list_findings", "task_brief", "node_detail"} {
		if !names[want] {
			t.Fatalf("test precondition: worker toolset lacks %q", want)
		}
	}
	unavailable := []string{"list_task_findings", "list_facts"}
	for _, name := range unavailable {
		if names[name] {
			t.Fatalf("test precondition: worker toolset unexpectedly contains %q", name)
		}
	}

	prevBinding := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(prevBinding) })
	SetFindingTrafficBindingEnabled(func() bool { return true })
	decorated, guidance := findingWorkflowTools("worker", tools)
	for _, tool := range decorated {
		if tool.Name() != "list_findings" {
			continue
		}
		if !strings.Contains(tool.Description(), "list_findings / node_detail") {
			t.Errorf("worker list_findings guidance did not see the full toolset: %q", tool.Description())
		}
		if strings.Contains(tool.Description(), "list_task_findings") {
			t.Errorf("worker list_findings guidance mentions list_task_findings: %q", tool.Description())
		}
	}
	autoTools, _ := findingWorkflowTools("auto", []actool.CoreTool{dummyTool("list_task_findings"), dummyTool("get_task_node_detail")})
	for _, tool := range autoTools {
		if tool.Name() == "list_task_findings" && !strings.Contains(tool.Description(), "list_task_findings / get_task_node_detail") {
			t.Errorf("orchestration list_task_findings guidance did not see the full toolset: %q", tool.Description())
		}
	}

	surfaces := map[string]string{
		"workerDefaultTmpl":  workerDefaultTmpl,
		"workerSeed":         BuiltinPromptSeeds()["worker"],
		"workerSystem":       workerSystem("", "", t.TempDir(), t.TempDir()),
		"hostStateBlockLead": hostStateBlockLead,
		"findingGuidance":    guidance,
	}
	for _, tool := range decorated {
		surfaces["tool:"+tool.Name()] = tool.Description()
	}
	for surface, text := range surfaces {
		for _, name := range unavailable {
			if strings.Contains(text, name) {
				t.Errorf("%s mentions unavailable worker tool %q", surface, name)
			}
		}
	}
	if !strings.Contains(workerDefaultTmpl, "check list_findings for an existing finding") {
		t.Error("worker prompt lost its duplicate check via list_findings")
	}
	if strings.Contains(BuiltinPromptSeeds()["pentest"], "list_task_findings") {
		t.Error("pentest prompt mentions list_task_findings, which it does not have")
	}

	workerAdvice := findingIDGuidanceFor(map[string]bool{"list_findings": true, "node_detail": true})
	if !strings.Contains(workerAdvice, "list_findings / node_detail") || strings.Contains(workerAdvice, "list_task_findings") {
		t.Errorf("worker finding-ID guidance names the wrong sources: %q", workerAdvice)
	}
	reporterAdvice := findingIDGuidanceFor(map[string]bool{"list_task_findings": true, "get_task_node_detail": true})
	if !strings.Contains(reporterAdvice, "list_task_findings / get_task_node_detail") || strings.Contains(reporterAdvice, "list_findings") {
		t.Errorf("reporter finding-ID guidance names the wrong sources: %q", reporterAdvice)
	}
}

func TestStoredWorkerToolDescriptionsAreUpgraded(t *testing.T) {
	ts := NewToolSet(nil, "")
	node := ts.nodeDetail()
	if got := DecorateTool(node, legacyNodeDetailDescriptionPlural, node.InputSchema()).Description(); got != nodeDetailDescription {
		t.Errorf("legacy plural node_detail description not upgraded: %q", got)
	}
	if got := DecorateTool(node, "operator node description", node.InputSchema()).Description(); got != "operator node description" {
		t.Errorf("custom node_detail description was overwritten: %q", got)
	}
	findings := ts.listFindings()
	upgraded := DecorateTool(findings, legacyListFindingsDescription, findings.InputSchema())
	if upgraded.Description() != findings.Description() {
		t.Errorf("legacy list_findings description not upgraded: %q", upgraded.Description())
	}
	if strings.Contains(upgraded.Description(), "list_facts") {
		t.Errorf("upgraded list_findings description still mentions list_facts: %q", upgraded.Description())
	}
	if got := DecorateTool(findings, "operator findings description", findings.InputSchema()).Description(); got != "operator findings description" {
		t.Errorf("custom list_findings description was overwritten: %q", got)
	}
}
