package traffic

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestTaskTrafficToolsKeepSharedHostRecordsSeparate(t *testing.T) {
	tr, dir := openTraffic(t)
	for _, row := range []struct{ id, task, body string }{
		{"own", "101", "OWN_ONLY"},
		{"foreign", "202", "FOREIGN_SECRET"},
	} {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id)
VALUES(?,1,'shared.example','GET','/','https://shared.example/',200,'text/plain',0,?, '',?)`, row.id, len(row.body), row.task); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,resp_body)
VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK',?)`, row.id, []byte(row.body)); err != nil {
			t.Fatal(err)
		}
	}
	hash := strings.Repeat("a", 64)
	if _, err := tr.DB().Exec(`INSERT INTO blob_refs(hash,exchange_id) VALUES(?, 'foreign')`, hash); err != nil {
		t.Fatal(err)
	}
	ownHash := strings.Repeat("b", 64)
	if _, err := tr.DB().Exec(`INSERT INTO blob_refs(hash,exchange_id) VALUES(?, 'own')`, ownHash); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "_blobs", "sha256", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("FOREIGN_BLOB"), 0o600); err != nil {
		t.Fatal(err)
	}
	ownPath := filepath.Join(dir, "_blobs", "sha256", ownHash[:2], ownHash+".bin")
	if err := os.MkdirAll(filepath.Dir(ownPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ownPath, []byte("OWN_BLOB"), 0o600); err != nil {
		t.Fatal(err)
	}

	tools := map[string]actool.CoreTool{}
	for _, tool := range tr.ToolsForTask("101") {
		tools[tool.Name()] = tool
	}
	call := func(name, input string) string {
		t.Helper()
		result, err := tools[name].Call(context.Background(), json.RawMessage(input), &actool.ToolContext{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return result.Flatten()
	}

	if got := call("traffic_search", `{"host":"shared.example"}`); !strings.Contains(got, `"id":"own"`) || strings.Contains(got, "foreign") {
		t.Errorf("traffic_search crossed task boundary: %s", got)
	}
	if got := call("traffic_get", `{"id":"own"}`); !strings.Contains(got, "OWN_ONLY") {
		t.Errorf("own traffic_get failed: %s", got)
	}
	if got := call("traffic_blob", `{"hash":"`+ownHash+`"}`); !strings.Contains(got, "OWN_BLOB") {
		t.Errorf("own traffic_blob failed: %s", got)
	}
	if got := tr.ToolsForTask(""); len(got) != 0 {
		t.Errorf("empty task id received %d traffic tools", len(got))
	}
	for _, test := range []struct{ name, input string }{
		{"traffic_get", `{"id":"foreign"}`},
		{"traffic_messages", `{"id":"foreign"}`},
		{"traffic_blob", `{"hash":"` + hash + `"}`},
		{"diff_identity", `{"baseline_id":"own","comparison_id":"foreign"}`},
	} {
		if got := call(test.name, test.input); !strings.Contains(got, "not available to this task") {
			t.Errorf("%s allowed foreign record: %s", test.name, got)
		}
	}
	if got := call("traffic_surface", `{"host":"shared.example"}`); !strings.Contains(got, `"sample_id":"own"`) || strings.Contains(got, `"sample_id":"foreign"`) {
		t.Errorf("traffic_surface crossed task boundary: %s", got)
	}
}
