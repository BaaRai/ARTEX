package db

import (
	"strconv"
	"testing"
)

// Only a person's allow of a tool ask is spent, once, and only for its input.
func TestConsumeDriverApprovalNeedsHumanToolApproval(t *testing.T) {
	d := openTargetDB(t)
	taskID := strconv.FormatInt(targetTask(t, d, TaskCreateOptions{}).ID, 10)
	row := func(status, decidedBy, source string, merged bool) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, taskID, "external-driver", "Bash", []byte(`{}`), "ask", &InterceptAudit{InputDigest: "digest", MergedAsk: merged})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE intercept_pending SET status=$2, decided_by=$3, decision_source=$4 WHERE id=$1`, id, status, decidedBy, source); err != nil {
			t.Fatal(err)
		}
		return id
	}
	for _, c := range []struct {
		name, status, decidedBy, source string
		merged                          bool
		digest                          string
		want                            bool
	}{
		{"a person's allow of an ask", "allowed", "human", "rule", false, "digest", true},
		{"a target request that carried the ask", "allowed", "human", "target", true, "digest", true},
		{"a target request alone", "allowed", "human", "target", false, "digest", false},
		{"allowed by a rule", "allowed", "rule", "rule", false, "digest", false},
		{"allowed by the model", "allowed", "model", "model", false, "digest", false},
		{"allowed by turbo", "allowed", DecidedByTurbo, "rule", false, "digest", false},
		{"denied", "denied", "human", "rule", false, "digest", false},
		{"another input", "allowed", "human", "rule", false, "other", false},
	} {
		id := row(c.status, c.decidedBy, c.source, c.merged)
		if ok, err := d.ConsumeDriverApproval(t.Context(), id, taskID, "Bash", c.digest, "driver_1"); err != nil || ok != c.want {
			t.Errorf("%s: %v %v, want %v", c.name, ok, err, c.want)
		}
		if ok, err := d.ConsumeDriverApproval(t.Context(), id, taskID, "Bash", c.digest, "driver_2"); err != nil || ok {
			t.Errorf("%s, a second time: %v %v", c.name, ok, err)
		}
	}
}
