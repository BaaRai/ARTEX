package db

import "testing"

func TestTaskCredentialSource(t *testing.T) {
	got, err := (TaskCredentialInput{Domain: "app.example", Username: "u", Password: "p", Source: TaskCredentialSourceTarget}).normalize()
	if err != nil || got.Source != TaskCredentialSourceTarget {
		t.Fatalf("target source = %+v %v", got, err)
	}
	got, err = (TaskCredentialInput{Domain: "app.example", Username: "u", Password: "p", Source: "loot"}).normalize()
	if err != nil || got.Source != TaskCredentialSourceUser {
		t.Fatalf("unknown source = %+v %v", got, err)
	}
	if _, err := (TaskCredentialInput{Domain: "app.example", Username: "u", Source: TaskCredentialSourceTarget}).normalize(); err == nil {
		t.Fatal("a target secret with an empty password was accepted")
	}
	if AgentWrittenCredentialSource(TaskCredentialSourceUser) || !AgentWrittenCredentialSource(TaskCredentialSourceTarget) {
		t.Fatal("target-supplied rows must be framed with agent-written credentials")
	}
}
