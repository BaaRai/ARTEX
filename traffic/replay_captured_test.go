package traffic

import (
	"context"
	"testing"
	"time"
)

func TestReplayCaptured(t *testing.T) {
	tr, _ := openTraffic(t)
	start := time.Unix(1_800_000_000, 0)
	add := func(id string, offset int64, method, url, task string, incomplete int) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id,incomplete) VALUES(?,?,'t.local',?,'/',?,200,?,?)`,
			id, start.Unix()+offset, method, url, task, incomplete); err != nil {
			t.Fatal(err)
		}
	}
	add("early", -1, "POST", "https://t.local/early", "", 0)
	add("same", 0, "POST", "https://T.local:443/a?x=2", "", 0)
	add("own", 5, "GET", "https://t.local", "retest-4", 0)
	add("task", 5, "GET", "https://t.local/task", "17", 0)
	add("cut", 5, "GET", "https://t.local/cut", "", 1)
	for name, tc := range map[string]struct {
		method, url string
		want        bool
	}{
		"other query":         {"post", "https://t.local/a?x=1", true},
		"own traffic":         {"GET", "https://t.local/", true},
		"before the run":      {"POST", "https://t.local/early", false},
		"another method":      {"GET", "https://t.local/a", false},
		"another path":        {"POST", "https://t.local/a/b", false},
		"another host":        {"POST", "https://u.local/a", false},
		"traffic of a task":   {"GET", "https://t.local/task", false},
		"incomplete exchange": {"GET", "https://t.local/cut", false},
	} {
		got, err := tr.ReplayCaptured(context.Background(), tc.method, tc.url, "retest-4", start)
		if err != nil || got != tc.want {
			t.Errorf("%s: %t %v, want %t", name, got, err, tc.want)
		}
	}
	if got, err := tr.ReplayCaptured(context.Background(), "GET", "https://t.local/", "retest-5", start); got || err != nil {
		t.Errorf("the traffic of another retest counted: %t %v", got, err)
	}
	if _, err := tr.ReplayCaptured(context.Background(), "GET", "/relative", "", start); err == nil {
		t.Error("a URL without host was accepted")
	}
	if _, err := (*Traffic)(nil).ReplayCaptured(context.Background(), "GET", "https://t.local/", "", start); err == nil {
		t.Error("a missing store is not an answer")
	}
}
