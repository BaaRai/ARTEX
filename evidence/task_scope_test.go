package evidence

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestPrepareRejectsForeignTrafficOnSharedHost(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	for _, row := range []struct{ id, taskID, body string }{
		{"own", "101", "TASK_A_ONLY"}, {"foreign", "202", "TASK_B_SECRET"},
	} {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'shared.example','GET','/','https://shared.example/',200,'text/plain',0,?,'',?)`, row.id, len(row.body), row.taskID); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,resp_head,resp_body) VALUES(?,'HTTP/1.1 200 OK',?)`, row.id, []byte(row.body)); err != nil {
			t.Fatal(err)
		}
	}
	s := New(nil, tr, filepath.Join(t.TempDir(), "evidence"))
	if got, err := s.prepare(context.Background(), 101, []db.TrafficRef{{TrafficID: "own"}}); err != nil || len(got) != 1 {
		t.Fatalf("own evidence: count=%d err=%v", len(got), err)
	}
	if _, err := s.prepare(context.Background(), 101, []db.TrafficRef{{TrafficID: "foreign"}}); err == nil || !strings.Contains(err.Error(), "different task") {
		t.Fatalf("foreign evidence accepted: %v", err)
	}
	if ok, err := s.TrafficExistsForTask(context.Background(), 101, "foreign"); err != nil || ok {
		t.Fatalf("foreign proof: ok=%v err=%v", ok, err)
	}
}
