package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestTaskCredentialSaveResultReportsRefusal(t *testing.T) {
	stored := db.TaskCredential{
		ID: 7, Domain: "app.example", Username: "alias",
		Password: "not-in-the-result", Source: db.TaskCredentialSourceUser, Note: "register this",
	}
	res, err := taskCredentialSaveResult(stored, db.ErrTaskCredentialKept)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatal("a refused save was reported as a tool error")
	}
	got := decodeSaveResult(t, res.Flatten())
	if got["saved"] != false {
		t.Fatalf("saved = %#v", got["saved"])
	}
	if _, ok := got["password"]; ok {
		t.Fatal("refusal result included the password")
	}
	if strings.Contains(res.Flatten(), stored.Password) {
		t.Fatal("refusal text contained the stored password")
	}
	if got["id"] != float64(7) || got["domain"] != stored.Domain || got["username"] != stored.Username || got["source"] != db.TaskCredentialSourceUser {
		t.Fatalf("row identity = %#v", got)
	}
	reason, _ := got["reason"].(string)
	if reason == "" {
		t.Fatal("refusal result had no reason")
	}
}

func TestTaskCredentialSaveResultSuccess(t *testing.T) {
	stored := db.TaskCredential{ID: 3, Domain: "app.example", Username: "alias", Source: db.TaskCredentialSourceAgent}
	res, err := taskCredentialSaveResult(stored, nil)
	if err != nil || res.IsError {
		t.Fatalf("err=%v isError=%v", err, res.IsError)
	}
	got := decodeSaveResult(t, res.Flatten())
	if got["saved"] != true {
		t.Fatalf("saved = %#v", got["saved"])
	}
	if _, ok := got["use_limit"]; ok {
		t.Fatal("an agent save included use_limit")
	}

	stored.Source = db.TaskCredentialSourceTarget
	res, err = taskCredentialSaveResult(stored, nil)
	if err != nil || res.IsError {
		t.Fatalf("err=%v isError=%v", err, res.IsError)
	}
	got = decodeSaveResult(t, res.Flatten())
	if got["use_limit"] != TargetCredentialUseLimit {
		t.Fatalf("use_limit = %#v", got["use_limit"])
	}
}

func TestTaskCredentialSaveResultOtherError(t *testing.T) {
	res, err := taskCredentialSaveResult(db.TaskCredential{}, errors.New("db down"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "db down") {
		t.Fatalf("isError=%v text=%q", res.IsError, res.Flatten())
	}
}

func TestTaskCredentialSaveRequiresRecovered(t *testing.T) {
	tool := (&ToolSet{}).saveTaskCredential()
	schema := tool.InputSchema()
	required, ok := schema["required"].([]string)
	if !ok {
		t.Fatalf("required schema = %#v", schema["required"])
	}
	found := false
	for _, name := range required {
		if name == "recovered" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("required schema omitted recovered: %#v", required)
	}

	res, err := tool.Call(context.Background(), json.RawMessage(`{"domain":"app.example","username":"u","password":"p"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "recovered") {
		t.Fatalf("missing recovered result = isError:%v text:%q", res.IsError, res.Flatten())
	}
}

func decodeSaveResult(t *testing.T, text string) map[string]any {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	return got
}
