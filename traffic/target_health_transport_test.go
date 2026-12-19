package traffic

import (
	"fmt"
	"testing"
	"time"
)

func transportSample(task, host, source, id string, at time.Time) TargetHealthSample {
	return TargetHealthSample{
		TaskID: task, Host: host, Method: "GET", StatusCode: 502,
		ExchangeID: id, Transport: true, Source: source, At: at,
	}
}

func TestTargetHealthTransportWarnsAfterHealthyBaseline(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(1_000, 0)
	tr.now = func() time.Time { return now }
	const host = "10.250.3.33:43300"

	if _, warn := tr.Observe(TargetHealthSample{TaskID: "396", Host: host, StatusCode: 200}); warn {
		t.Fatal("healthy response warned")
	}
	for i := 0; i < 4; i++ {
		now = now.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("396", host, "proxy", fmt.Sprintf("p%d", i), now)); warn {
			t.Fatalf("warned early at failure %d", i+1)
		}
	}
	now = now.Add(time.Second)
	ev, warn := tr.ObserveTransport(transportSample("396", host, "proxy", "p4", now))
	if !warn {
		t.Fatal("expected transport warning at 5 failures after healthy baseline")
	}
	if !ev.Transport || ev.Unreachable || ev.Host != host || ev.Consecutive != 5 {
		t.Fatalf("event = %+v", ev)
	}
}

func TestTargetHealthTransportIgnoresFailuresWithoutHealthyBaseline(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(2_000, 0)
	tr.now = func() time.Time { return now }
	const host = "10.250.3.33:43300"

	// Port scanning / SOCKS5 probing against a host:port that has never answered
	// a healthy response must never count or escalate.
	for i := 0; i < 100; i++ {
		now = now.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("396", host, "audit:socks5", fmt.Sprintf("scan-%d", i), now)); warn {
			t.Fatalf("warned on scan failure %d without healthy baseline", i+1)
		}
	}
	if _, warn := tr.Observe(TargetHealthSample{TaskID: "396", Host: host, StatusCode: 200}); warn {
		t.Fatal("healthy response warned")
	}
	for i := 0; i < 5; i++ {
		now = now.Add(time.Second)
		_, warn := tr.ObserveTransport(transportSample("396", host, "audit:socks5", fmt.Sprintf("post-%d", i), now))
		if i == 4 && !warn {
			t.Fatal("transport warning did not fire after a healthy baseline")
		}
		if i < 4 && warn {
			t.Fatalf("warned early at %d", i+1)
		}
	}
}

func TestTargetHealthTransportKeyedByTaskAndHostPort(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(3_000, 0)
	tr.now = func() time.Time { return now }
	for _, h := range []string{"app.example.test:80", "app.example.test:443", "other.example.test:80"} {
		tr.Observe(TargetHealthSample{TaskID: "7", Host: h, StatusCode: 200})
	}
	tr.Observe(TargetHealthSample{TaskID: "8", Host: "app.example.test:80", StatusCode: 200})

	for i := 0; i < 4; i++ {
		now = now.Add(time.Second)
		tr.ObserveTransport(transportSample("7", "app.example.test:80", "proxy", fmt.Sprintf("a%d", i), now))
		tr.ObserveTransport(transportSample("7", "app.example.test:443", "proxy", fmt.Sprintf("b%d", i), now))
		tr.ObserveTransport(transportSample("7", "other.example.test:80", "proxy", fmt.Sprintf("c%d", i), now))
		tr.ObserveTransport(transportSample("8", "app.example.test:80", "proxy", fmt.Sprintf("d%d", i), now))
	}
	now = now.Add(time.Second)
	ev, warn := tr.ObserveTransport(transportSample("7", "APP.EXAMPLE.TEST:80", "proxy", "a4", now))
	if !warn || ev.Host != "app.example.test:80" || ev.TaskID != "7" {
		t.Fatalf("fifth failure on task 7 / port 80 = warn=%v ev=%+v", warn, ev)
	}
	// A bare hostname is not a transport key and must not be counted.
	for i := 0; i < 20; i++ {
		now = now.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", "app.example.test", "proxy", fmt.Sprintf("bare-%d", i), now)); warn {
			t.Fatal("bare hostname transport failure was counted")
		}
	}
}

func TestTargetHealthTransportDeduplicatesSourcesAndResets(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(4_000, 0)
	tr.now = func() time.Time { return now }
	const host = "app.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "9", Host: host, StatusCode: 200})

	base := now
	// The recording proxy and the egress audit report each failure in the same
	// second: both sources together count as one failure per attempt.
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "flow-0", base)); warn {
		t.Fatal("warned at first failure")
	}
	if _, warn := tr.ObserveTransport(transportSample("9", host, "audit:capture-https-connect", "audit-0", base)); warn {
		t.Fatal("duplicate cross-source failure warned")
	}
	// The exact same source and exchange id is deduplicated even later.
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "flow-0", base.Add(time.Second))); warn {
		t.Fatal("exact duplicate warned")
	}
	for i := 1; i < 4; i++ {
		at := base.Add(time.Duration(i) * 2 * time.Second)
		if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", fmt.Sprintf("flow-%d", i), at)); warn {
			t.Fatalf("warned early on proxy %d", i+1)
		}
		if _, warn := tr.ObserveTransport(transportSample("9", host, "audit:capture-https-connect", fmt.Sprintf("audit-%d", i), at)); warn {
			t.Fatalf("warned early on duplicate audit %d", i+1)
		}
	}
	at := base.Add(8 * time.Second)
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "flow-4", at)); !warn {
		t.Fatal("expected warning on fifth distinct failure")
	}
	// A healthy response (including a 404 <500) resets the counter and re-arms
	// the warning.
	tr.Observe(TargetHealthSample{TaskID: "9", Host: host, StatusCode: 404})
	for i := 0; i < 4; i++ {
		at = at.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", fmt.Sprintf("r%d", i), at)); warn {
			t.Fatalf("warned early after recovery at %d", i+1)
		}
	}
	at = at.Add(time.Second)
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "r4", at)); !warn {
		t.Fatal("warning did not re-arm after healthy recovery")
	}

	// A 500 is not a successful response: it does not reset transport streaks.
	tr.Observe(TargetHealthSample{TaskID: "9", Host: host, StatusCode: 200})
	at = at.Add(time.Second)
	for i := 0; i < 3; i++ {
		at = at.Add(time.Second)
		tr.ObserveTransport(transportSample("9", host, "proxy", fmt.Sprintf("five-%d", i), at))
	}
	tr.Observe(TargetHealthSample{TaskID: "9", Host: host, StatusCode: 500})
	at = at.Add(time.Second)
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "five-3", at)); warn {
		t.Fatal("warned before fifth failure after 500")
	}
	at = at.Add(time.Second)
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "five-4", at)); !warn {
		t.Fatal("500 reset the transport streak")
	}
}

func TestTargetHealthTransportEscalatesAfterAdditionalFailures(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(5_000, 0)
	tr.now = func() time.Time { return now }
	const host = "10.250.3.33:43300"
	tr.Observe(TargetHealthSample{TaskID: "396", Host: host, StatusCode: 200})

	var warnEvent TargetHealthEvent
	for i := 0; i < 5; i++ {
		now = now.Add(time.Second)
		ev, warn := tr.ObserveTransport(transportSample("396", host, "proxy", fmt.Sprintf("w%d", i), now))
		if i == 4 {
			if !warn {
				t.Fatal("missing warning at 5 failures")
			}
			warnEvent = ev
		}
	}
	for i := 0; i < 9; i++ {
		now = now.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("396", host, "proxy", fmt.Sprintf("e%d", i), now)); warn {
			t.Fatalf("escalated early at additional failure %d", i+1)
		}
	}
	now = now.Add(time.Second)
	ev, warn := tr.ObserveTransport(transportSample("396", host, "proxy", "e9", now))
	if !warn || !ev.Unreachable || !ev.Transport || ev.Outage != warnEvent.Outage || ev.Consecutive != 10 {
		t.Fatalf("escalation event = warn=%v ev=%+v warning=%+v", warn, ev, warnEvent)
	}
	if _, warn := tr.ObserveTransport(transportSample("396", host, "proxy", "e10", now.Add(time.Second))); warn {
		t.Fatal("escalated twice for the same outage")
	}
	if !tr.EventCurrent(ev) {
		t.Fatal("unreachable event did not stay current before recovery")
	}
	tr.Observe(TargetHealthSample{TaskID: "396", Host: host, StatusCode: 200})
	if tr.EventCurrent(ev) {
		t.Fatal("event stayed current after healthy recovery")
	}
}

func TestTargetHealthTransportWindowPrunesOldFailures(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(6_000, 0)
	tr.now = func() time.Time { return now }
	const host = "app.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200})
	for i := 0; i < 5; i++ {
		now = now.Add(8 * time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", host, "proxy", fmt.Sprintf("old%d", i), now)); warn {
			t.Fatalf("warning fired across a >30s span at failure %d", i+1)
		}
	}
}
