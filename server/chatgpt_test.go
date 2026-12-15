package server

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

func TestChatGPTModelSelection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "codex")
	const fake = `#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) echo '{"id":'$id',"result":{}}' ;;
    *'"method":"account/read"'*) echo '{"id":'$id',"result":{"account":{"type":"chatgpt"}}}' ;;
    *'"method":"model/list"'*) echo '{"id":'$id',"result":{"data":[{"model":"default","isDefault":true},{"model":"selected"}]}}' ;;
    *'"method":"thread/start"'*'"model":"selected"'*) echo '{"id":'$id',"result":{"thread":{"id":"t"}}}' ;;
    *'"method":"turn/start"'*)
      echo '{"id":'$id',"result":{"turn":{"id":"u"}}}'
      echo '{"method":"item/agentMessage/delta","params":{"threadId":"t","delta":"OK"}}'
      echo '{"method":"turn/completed","params":{"threadId":"t","turn":{"status":"completed"}}}' ;;
    *'"method":"thread/start"'*) exit 1 ;;
  esac
done
`
	if err := os.WriteFile(path, []byte(fake), 0700); err != nil {
		t.Fatal(err)
	}
	client := agent.NewChatGPTAppServerClient(agent.ChatGPTAppServerConfig{
		Enabled: true, Executable: path, CredentialDir: filepath.Join(dir, "auth"), WorkingDir: filepath.Join(dir, "work"),
	})
	defer client.Close()
	s := &Server{chatgpt: client}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	w := httptest.NewRecorder()
	s.chatGPTModels(w, httptest.NewRequestWithContext(ctx, "GET", "/api/llm/chatgpt/models", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"models":["default","selected"]`) {
		t.Fatal(w.Body.String())
	}
	for _, tt := range []struct {
		model string
		code  int
	}{{"unavailable", 400}, {"selected", 200}} {
		w := httptest.NewRecorder()
		s.chatGPTTest(w, httptest.NewRequestWithContext(ctx, "POST", "/api/llm/chatgpt/test", strings.NewReader(`{"model":"`+tt.model+`"}`)))
		if w.Code != tt.code || (tt.code == 200 && !strings.Contains(w.Body.String(), `"reply":"OK"`)) {
			t.Fatalf("%s: %d %s", tt.model, w.Code, w.Body.String())
		}
	}
}
