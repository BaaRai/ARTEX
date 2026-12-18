package traffic

import (
	"strings"
	"testing"
)

func stagnationSample(status int, skeleton, body, exchange string) StagnationSample {
	return StagnationSample{
		TaskID: "7", Host: "app.example.test", Method: "GET", Template: "/api/items",
		ExchangeID: exchange, StatusCode: status, Skeleton: skeleton, HeaderFP: "fp1",
		ContentType: "application/json", Body: []byte(body),
	}
}

func TestStagnationDefaultRepeatIs25(t *testing.T) {
	t.Setenv(StagnationRepeatEnv, "")
	if got := StagnationRepeat(); got != 25 {
		t.Fatalf("StagnationRepeat() = %d, want 25", got)
	}
	if got := StagnationThreshold(25, 1); got != 25 {
		t.Fatalf("tier 1 = %d", got)
	}
	if got := StagnationThreshold(25, 2); got != 75 {
		t.Fatalf("tier 2 = %d", got)
	}
	if got := StagnationThreshold(25, 3); got != 150 {
		t.Fatalf("tier 3 = %d", got)
	}
	t.Setenv(StagnationRepeatEnv, "9")
	if got := StagnationRepeat(); got != 9 {
		t.Fatalf("override = %d, want 9", got)
	}
	t.Setenv(StagnationRepeatEnv, "bad")
	if got := StagnationRepeat(); got != 25 {
		t.Fatalf("invalid override = %d, want 25", got)
	}
}

func TestStagnationTiers25_75_150(t *testing.T) {
	tr := NewStagnationTracker(25)
	var warns []int
	for i := 1; i <= 150; i++ {
		ev := tr.Observe(stagnationSample(200, "sk1", `{"count":1}`, "100-0001"))
		if ev.Warn {
			warns = append(warns, i)
			if ev.Tier != i {
				t.Fatalf("warning at %d has tier %d", i, ev.Tier)
			}
		}
		if i != 25 && i != 75 && i != 150 && ev.Warn {
			t.Fatalf("unexpected warning at %d", i)
		}
	}
	if len(warns) != 3 || warns[0] != 25 || warns[1] != 75 || warns[2] != 150 {
		t.Fatalf("warning positions = %v, want [25 75 150]", warns)
	}
}

func TestStagnationResetsOnNewSignature(t *testing.T) {
	tr := NewStagnationTracker(25)
	for i := 0; i < 24; i++ {
		if ev := tr.Observe(stagnationSample(404, "sk1", "", "100-0001")); ev.Warn {
			t.Fatalf("warning before tier at %d", i)
		}
	}
	ev := tr.Observe(stagnationSample(404, "sk2", "", "100-0002"))
	if !ev.Novelty || ev.Consecutive != 1 || ev.Warn {
		t.Fatalf("new signature did not reset: %+v", ev)
	}
	for i := 0; i < 23; i++ {
		if ev := tr.Observe(stagnationSample(404, "sk2", "", "100-0003")); ev.Warn {
			t.Fatalf("warning after reset too early at %d", i)
		}
	}
	if ev := tr.Observe(stagnationSample(404, "sk2", "", "100-0004")); !ev.Warn || ev.Tier != 25 {
		t.Fatalf("first tier after reset = %+v", ev)
	}
}

func TestStagnationDoesNotBlockChanging200Scalars(t *testing.T) {
	tr := NewStagnationTracker(25)
	for i := 0; i < 40; i++ {
		body := `{"count":` + string(rune('1'+(i%9))) + `,"token":"SECRET` + string(rune('A'+(i%20))) + `"}`
		ev := tr.Observe(stagnationSample(200, "sk1", body, "100-0001"))
		if i == 0 {
			if !ev.Novelty {
				t.Fatalf("first sample should be novel: %+v", ev)
			}
			continue
		}
		if ev.Warn {
			t.Fatalf("changing 200 scalars warned at %d: %+v", i, ev)
		}
		if !ev.OracleChanged || len(ev.Delta.ChangedFields) == 0 {
			t.Fatalf("changing 200 scalars did not produce a delta at %d: %+v", i, ev)
		}
		for _, field := range ev.Delta.ChangedFields {
			if strings.Contains(field, "SECRET") {
				t.Fatalf("delta leaked a value: %q", field)
			}
		}
		if ev.Consecutive != 0 {
			t.Fatalf("streak not reset on oracle change at %d: %d", i, ev.Consecutive)
		}
	}
}

func TestCompactOKValuesFieldsAndNoValues(t *testing.T) {
	delta := CompactOKValues(
		[]byte(`{"id":1,"user":{"name":"alice","token":"SECRET-ONE"},"items":[1,2]}`),
		[]byte(`{"id":2,"user":{"name":"alice2","token":"SECRET-TWO"},"items":[1,2,3]}`),
		"application/json",
	)
	if len(delta.ChangedFields) == 0 || delta.Truncated {
		t.Fatalf("delta = %+v", delta)
	}
	got := strings.Join(delta.ChangedFields, "|")
	for _, want := range []string{"$.id", "$.user.name", "$.user.token", "$.items:length"} {
		if !strings.Contains(got, want) {
			t.Errorf("delta %q missing %q", got, want)
		}
	}
	for _, secret := range []string{"SECRET-ONE", "SECRET-TWO", "alice", "alice2"} {
		if strings.Contains(got, secret) {
			t.Fatalf("delta leaked %q: %q", secret, got)
		}
	}
	same := CompactOKValues([]byte(`{"a":1}`), []byte(`{"a":1}`), "application/json")
	if len(same.ChangedFields) != 0 {
		t.Fatalf("equal JSON changed: %+v", same)
	}

	htmlDelta := CompactOKValues(
		[]byte(`<html><body><h1>Alpha SECRETVALUE</h1><p data-x="1">hello</p></body></html>`),
		[]byte(`<html><body><h1>Alpha SECRETVALUE2</h1><p data-x="2">hello</p></body></html>`),
		"text/html",
	)
	if len(htmlDelta.ChangedFields) == 0 || htmlDelta.Truncated {
		t.Fatalf("html delta = %+v", htmlDelta)
	}
	hgot := strings.Join(htmlDelta.ChangedFields, "|")
	if strings.Contains(hgot, "SECRETVALUE") {
		t.Fatalf("html delta leaked value: %q", hgot)
	}
	if !strings.Contains(hgot, "text()") && !strings.Contains(hgot, "/@data-x") {
		t.Fatalf("html delta has no paths: %q", hgot)
	}
}
