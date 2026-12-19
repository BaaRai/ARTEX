package traffic

import "testing"

func TestTargetHealthWarnsOnGatewayStormAcrossRoutes(t *testing.T) {
	tr := NewTargetHealthTracker()
	base := TargetHealthSample{TaskID: "7", Host: "10.0.0.5:8080", Template: "/login", Method: "GET"}
	// No warning before the host has ever answered normally.
	for i := 0; i < 20; i++ {
		base.StatusCode = 502
		if _, warn := tr.Observe(base); warn {
			t.Fatal("warned before any healthy response")
		}
	}
	healthy := base
	healthy.StatusCode = 200
	if _, warn := tr.Observe(healthy); warn {
		t.Fatal("healthy response warned")
	}
	// 15 consecutive failures on one route are not enough: requires 2 routes.
	for i := 0; i < 14; i++ {
		base.StatusCode = 502
		if _, warn := tr.Observe(base); warn {
			t.Fatalf("warned early at failure %d", i+1)
		}
	}
	other := base
	other.Template = "/dashboard"
	other.Method = "POST"
	other.StatusCode = 503
	ev, warn := tr.Observe(other)
	if !warn {
		t.Fatal("expected target-health warning at 15 consecutive failures over 2 routes")
	}
	if ev.Consecutive != 15 || len(ev.Routes) != 2 || ev.Host != "10.0.0.5:8080" || ev.LastStatusCode != 503 {
		t.Fatalf("event = %+v", ev)
	}
	// The same outage warns only once.
	base.StatusCode = 502
	if _, warn := tr.Observe(base); warn {
		t.Fatal("warned twice for the same outage")
	}
	// A healthy response re-arms the detector for a later outage.
	if _, warn := tr.Observe(healthy); warn {
		t.Fatal("healthy response warned")
	}
	for i := 0; i < 15; i++ {
		s := base
		if i%2 == 1 {
			s.Template = "/dashboard"
		}
		s.StatusCode = 0 // transport error
		if _, warn := tr.Observe(s); warn && i != 14 {
			t.Fatalf("warned early after recovery at failure %d", i+1)
		}
	}
}

func TestTargetHealthNonFailureResetsStreak(t *testing.T) {
	tr := NewTargetHealthTracker()
	healthy := TargetHealthSample{TaskID: "7", Host: "app.example.test", Template: "/a", Method: "GET", StatusCode: 200}
	if _, warn := tr.Observe(healthy); warn {
		t.Fatal("healthy warned")
	}
	for i := 0; i < 14; i++ {
		s := healthy
		s.StatusCode = 502
		if _, warn := tr.Observe(s); warn {
			t.Fatalf("early warn at %d", i+1)
		}
	}
	// A 500 is not a gateway failure; it resets the consecutive run.
	reset := healthy
	reset.StatusCode = 500
	if _, warn := tr.Observe(reset); warn {
		t.Fatal("500 warned")
	}
	for i := 0; i < 14; i++ {
		s := healthy
		s.StatusCode = 504
		s.Template = "/b"
		if _, warn := tr.Observe(s); warn {
			t.Fatalf("early warn after reset at %d", i+1)
		}
	}
}
