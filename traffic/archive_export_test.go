package traffic

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestExportHostsSingleConnection(t *testing.T) {
	tr, root := openTraffic(t)
	tr.db.SetMaxOpenConns(1)
	// A nested query while the outer cursor is open would wait forever.
	timer := time.AfterFunc(10*time.Second, func() { tr.db.Close() })
	defer timer.Stop()
	if err := os.Mkdir(filepath.Join(root, "legacy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "legacy", "request.http"), []byte("legacy request"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`
INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES
  ('z',1,'a.example','GET','/','/',200,'text/plain',0,0,'legacy'),
  ('a',1,'b.example','GET','/','/',200,'text/plain',0,0,'legacy'),
  ('b',0,'b.example','GET','/','/',200,'text/plain',0,0,''),
  ('missing',0,'other.example','GET','/','/',200,'text/plain',0,0,'');
INSERT INTO exchange_bodies(id,req_head) VALUES ('a','indexed request'), ('b','');
INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome) VALUES
  ('z',0,'request',7,'applied'), ('z',1,'request',NULL,'applied'), ('z',2,'request',2,'applied');`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if n, err := tr.ExportHosts([]string{"a.example", "b.example"}, dir); err != nil || n != 3 {
		t.Fatalf("ExportHosts = (%d, %v), want (3, nil)", n, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	got := snapshot.Exchanges
	if len(got) != 3 || got[0].ID != "b" || got[1].ID != "a" || got[2].ID != "z" {
		t.Fatalf("expected exchanges ordered by ts then id, got %+v", got)
	}
	if got[0].ReqHead != "" || got[1].ReqHead != "indexed request" || got[2].ReqHead != "legacy request" {
		t.Fatalf("unexpected body selection: %+v", got)
	}
	if !got[2].Rewritten || !slices.Equal(got[2].RewriteRuleIDs, []int64{2, 7}) {
		t.Fatalf("unexpected applied rules: %+v", got[2])
	}
	if n, err := tr.ExportHosts([]string{"other.example"}, t.TempDir()); n != 0 || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing body: ExportHosts = (%d, %v), want (0, sql.ErrNoRows)", n, err)
	}
}

func BenchmarkExportHosts(b *testing.B) {
	for _, bodySize := range []int{128, 16 << 10} {
		b.Run(fmt.Sprintf("%dB", bodySize), func(b *testing.B) {
			tr, err := Open(b.TempDir(), "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			defer tr.Close()
			const count = 512
			hosts := []string{"a.example", "b.example"}
			if _, err := tr.db.Exec(`WITH RECURSIVE seq(i) AS (
  VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<?
)
INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
SELECT 'ex-'||i, i/8, CASE i%2 WHEN 0 THEN ? ELSE ? END, 'GET','/','/',200,'text/plain',0,?,''
FROM seq`, count, hosts[0], hosts[1], bodySize); err != nil {
				b.Fatal(err)
			}
			if _, err := tr.db.Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,resp_body)
SELECT id, 'GET / HTTP/1.1', 'HTTP/1.1 200 OK', zeroblob(resp_len) FROM exchanges`); err != nil {
				b.Fatal(err)
			}
			if _, err := tr.db.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome)
SELECT id,0,'request',7,'applied' FROM exchanges WHERE rowid%4=0`); err != nil {
				b.Fatal(err)
			}
			dir := b.TempDir()
			b.ReportAllocs()
			for b.Loop() {
				if n, err := tr.ExportHosts(hosts, dir); err != nil || n != count {
					b.Fatalf("ExportHosts = (%d, %v), want (%d, nil)", n, err, count)
				}
			}
		})
	}
}
