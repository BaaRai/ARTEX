package notify

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func ntfyCfg(url string) map[string]any {
	return map[string]any{"server_url": url, "topic": "artex-alerts", "token": "tk_secret"}
}

func TestNtfySendSingleFinding(t *testing.T) {
	srv := capturePost(t, `{"id":"x"}`, func(t *testing.T, body map[string]any, r *http.Request) {
		if r.URL.Path != "/" {
			t.Errorf("JSON publishing posts to the server root, got %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer tk_secret" {
			t.Errorf("token auth missing: %q", got)
		}
		if body["topic"] != "artex-alerts" {
			t.Errorf("topic: %v", body["topic"])
		}
		if body["priority"] != float64(4) {
			t.Errorf("high severity should map to priority 4, got %v", body["priority"])
		}
		if body["click"] != "https://artex.local/function/findings/detail?id=42" {
			t.Errorf("click should be the detail link, got %v", body["click"])
		}
		if _, ok := body["markdown"]; ok {
			t.Error("markdown must stay off: finding text is untrusted")
		}
		msg, _ := body["message"].(string)
		if !strings.Contains(msg, "Assets: a.example.com, b.example.com") {
			t.Errorf("assets line missing: %q", msg)
		}
		if strings.Contains(msg, "id\nunfiltered") {
			t.Error("summary newlines must be collapsed")
		}
		title, _ := body["title"].(string)
		if !strings.Contains(title, `login page "SQL injection" risk`) {
			t.Errorf("title: %q", title)
		}
	})
	t.Setenv(AllowLocalTargetsEnv, "1")
	kept, err := ntfyChannel{}.Send(context.Background(), ntfyCfg(srv.URL), singleMsg())
	if err != nil || kept != 1 {
		t.Fatalf("send: kept=%d err=%v", kept, err)
	}
}

func TestNtfySendBatchAndBasicAuth(t *testing.T) {
	srv := capturePost(t, `{}`, func(t *testing.T, body map[string]any, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "ricardo" || pass != "pw" {
			t.Errorf("basic auth: %v %q %q", ok, user, pass)
		}
		if body["click"] != "https://artex.local/function/findings" {
			t.Errorf("a digest links to the findings list, got %v", body["click"])
		}
		if body["priority"] != float64(2) {
			t.Errorf("fixed priority should override automatic, got %v", body["priority"])
		}
	})
	t.Setenv(AllowLocalTargetsEnv, "1")
	cfg := map[string]any{"server_url": srv.URL + "/", "topic": "t", "username": "ricardo", "password": "pw", "priority": "2"}
	kept, err := ntfyChannel{}.Send(context.Background(), cfg, batchMsg(5))
	if err != nil || kept != 5 {
		t.Fatalf("send: kept=%d err=%v", kept, err)
	}
}

func TestNtfyBatchPacksUnderLimit(t *testing.T) {
	m := batchMsg(400)
	body, kept := ntfyText(m)
	if kept <= 0 || kept >= 400 {
		t.Fatalf("400 items cannot fit in one message, kept=%d", kept)
	}
	if len(body) > ntfyMessageLimit {
		t.Fatalf("body is %d bytes, over the %d limit", len(body), ntfyMessageLimit)
	}
	if !strings.Contains(body, "more in the next message") {
		t.Error("a truncated digest must say the rest follows")
	}
}

func TestNtfyValidate(t *testing.T) {
	cases := []struct {
		cfg map[string]any
		ok  bool
	}{
		{map[string]any{"topic": "ok_topic-1"}, true},
		{map[string]any{}, false},
		{map[string]any{"topic": "bad topic"}, false},
		{map[string]any{"topic": "t", "server_url": "ftp://x"}, false},
		{map[string]any{"topic": "t", "password": "p"}, false},
		{map[string]any{"topic": "t", "priority": "9"}, false},
		{map[string]any{"topic": "t", "task_progress": "verbose"}, true},
		{map[string]any{"topic": "t", "task_progress": "off", "priority": "auto"}, true},
		{map[string]any{"topic": "t", "task_progress": "everything"}, false},
	}
	for i, c := range cases {
		err := ntfyChannel{}.Validate(c.cfg)
		if (err == nil) != c.ok {
			t.Errorf("case %d (%v): err=%v, want ok=%v", i, c.cfg, err, c.ok)
		}
	}
}

func TestNtfyProgress(t *testing.T) {
	srv := capturePost(t, `{}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		if body["title"] != "ARTEX · scan finished" {
			t.Errorf("title: %v", body["title"])
		}
		tags, _ := body["tags"].([]any)
		if len(tags) != 2 || tags[0] != "artex" || tags[1] != "white_check_mark" {
			t.Errorf("tags: %v", tags)
		}
	})
	t.Setenv(AllowLocalTargetsEnv, "1")
	err := SendNtfyProgress(context.Background(), ntfyCfg(srv.URL), ProgressEvent{
		Title: "ARTEX · scan\nfinished", Body: "done", Tags: []string{"white_check_mark"},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNtfyRejectedIsPermanent(t *testing.T) {
	srv := replyServer(t, http.StatusUnauthorized, `{"code":40101,"error":"unauthorized"}`)
	t.Setenv(AllowLocalTargetsEnv, "1")
	_, err := ntfyChannel{}.Send(context.Background(), ntfyCfg(srv.URL), singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("401 must be permanent, got %v", err)
	}
	if strings.Contains(err.Error(), "tk_secret") {
		t.Fatal("token leaked into the error")
	}
}
