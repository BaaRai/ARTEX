package agent

import (
	"strings"
	"testing"
)

func TestWorkerPrompt_MentionsSNMP(t *testing.T) {
	staticPart, dynamicTail := workerSystemParts("127.0.0.1:8788", "", "/data", "/data/tasks/1/i10")
	system, _ := assembleWorkerSystem(staticPart, dynamicTail, DeferredInfo{}, true)
	prompt := strings.Join(system, "\n\n")

	for _, want := range []string{"snmpget", "snmpwalk", "snmpset", "SNMP", "task egress proxy", "UDP"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("worker prompt does not mention %q", want)
		}
	}
	if strings.Contains(prompt, "SNMPv3") {
		t.Errorf("worker prompt must not advertise unsupported SNMPv3")
	}
}
