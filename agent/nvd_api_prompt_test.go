package agent

import (
	"strings"
	"testing"
)

func TestNVDAPIGuidanceSurvivesPromptOverride(t *testing.T) {
	prev := PromptOverride()
	t.Cleanup(func() { SetPromptOverride(prev) })
	SetPromptOverride(func(string) (string, bool) { return "BARE BODY", true })

	for name, prompt := range map[string]string{
		"worker":  workerSystem("", "", "/data", "/run"),
		"pentest": chatSystem("pentest", "/data", "/work"),
	} {
		if !strings.Contains(prompt, nvdAPI20Endpoint) {
			t.Errorf("%s prompt missing NVD REST 2.0 endpoint", name)
		}
		if strings.Contains(prompt, "/rest/json/cves/1.0") {
			t.Errorf("%s prompt still names deprecated NVD REST 1.0 endpoint", name)
		}
	}

	if strings.Contains(chatSystem("assistant", "/data", "/work"), nvdAPI20Endpoint) {
		t.Error("general assistant prompt should not carry CVE-database guidance")
	}
}

func TestNVDAPIGuidanceIsNotDuplicated(t *testing.T) {
	body := "Existing guidance " + nvdAPI20Endpoint
	if got := nvdAPIGuidanceTail(body); got != "" {
		t.Errorf("nvdAPIGuidanceTail = %q, want no duplicate", got)
	}
}
