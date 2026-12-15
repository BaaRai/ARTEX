package traffic

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestTaskArchiveExcludesForeignTrafficAndRestoresOwner(t *testing.T) {
	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	for _, row := range []struct{ id, taskID, body string }{
		{"own", "101", "TASK_A_ONLY"}, {"foreign", "202", "TASK_B_SECRET"},
	} {
		if _, err := src.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'shared.example','GET','/','https://shared.example/',200,'text/plain',0,?,'',?)`, row.id, len(row.body), row.taskID); err != nil {
			t.Fatal(err)
		}
		if _, err := src.DB().Exec(`INSERT INTO exchange_bodies(id,resp_head,resp_body) VALUES(?,'HTTP/1.1 200 OK',?)`, row.id, []byte(row.body)); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	count, err := src.ExportTaskHosts("101", []string{"shared.example"}, dir)
	if err != nil || count != 1 {
		t.Fatalf("export count=%d err=%v", count, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snap ArchiveSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.Exchanges) != 1 || snap.Exchanges[0].ID != "own" || snap.Exchanges[0].TaskID != "101" {
		t.Fatalf("archive contains wrong task: %+v", snap.Exchanges)
	}
	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if n, err := dst.ImportArchive(dir); err != nil || n != 1 {
		t.Fatalf("import count=%d err=%v", n, err)
	}
	var taskID string
	if err := dst.DB().QueryRow(`SELECT task_id FROM exchanges WHERE id='own'`).Scan(&taskID); err != nil || taskID != "101" {
		t.Fatalf("restored task_id=%q err=%v", taskID, err)
	}
	var foreign int
	if err := dst.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE id='foreign'`).Scan(&foreign); err != nil || foreign != 0 {
		t.Fatalf("foreign count=%d err=%v", foreign, err)
	}
}
