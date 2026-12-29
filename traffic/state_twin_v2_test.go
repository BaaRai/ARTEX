package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestStateTwinSuggestedProbeAllCandidateKinds(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	const (
		aliceJWT       = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.aliceSigSecret123456"
		bobJWT         = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJib2IifQ.bobSigSecret987654"
		aliceCookie    = "ALICE_VAULT_SECRET_COOKIE_111111"
		bobCookie      = "BOB_VAULT_SECRET_COOKIE_222222"
		foreignCookie  = "FOREIGN_VAULT_SECRET_COOKIE_333333"
		secretPassword = "SuperSecretPassword!99"
	)

	// Host 1 (single.test): single actor, 0 jars -> workflow_step_skip uses RawHTTP;
	// race_window_candidate uses RaceHTTP (Concurrency=8); mass_assignment_candidate uses RawHTTP (CandidateFields);
	// passive GET-only lifecycle gets SuggestedProbe == nil.
	singleAuth := http.Header{"Authorization": {"Bearer " + aliceJWT}, "Content-Type": {"application/json"}}
	createOrd := seedStateExchange(t, tr, "1", "POST", "https://api.single.test/v1/orders",
		singleAuth, []byte(`{"item":"laptop"}`),
		201, nil, []byte(`{"order_id":"ord_1","status":"draft"}`))
	jumpOrd := seedStateExchange(t, tr, "1", "PATCH", "https://api.single.test/v1/orders/ord_1",
		singleAuth, []byte(`{"status":"shipped"}`),
		200, nil, []byte(`{"order_id":"ord_1","status":"shipped"}`))

	seedStateExchange(t, tr, "1", "GET", "https://api.single.test/v1/wallets/wal_1",
		singleAuth, nil, 200, nil, []byte(`{"wallet_id":"wal_1","balance":100}`))
	withdrawEx := seedStateExchange(t, tr, "1", "POST", "https://api.single.test/v1/wallets/wal_1/withdraw",
		singleAuth, []byte(`{"amount":25}`),
		200, nil, []byte(`{"wallet_id":"wal_1","balance":75}`))

	seedStateExchange(t, tr, "1", "GET", "https://api.single.test/v1/users/7",
		singleAuth, nil, 200, nil,
		[]byte(`{"id":7,"name":"alice","role":"member","is_admin":false,"credits":5,"password_hash":"`+secretPassword+`"}`))
	patchUserEx := seedStateExchange(t, tr, "1", "PATCH", "https://api.single.test/v1/users/7",
		singleAuth, []byte(`{"name":"alice2"}`),
		200, nil, []byte(`{"id":7,"name":"alice2","role":"member","is_admin":false,"credits":5}`))

	// Passive read-only GET lifecycle on /v1/tickets -> no SuggestedProbe.
	seedStateExchange(t, tr, "1", "GET", "https://api.single.test/v1/tickets/tkt_1",
		singleAuth, nil, 200, nil, []byte(`{"ticket_id":"tkt_1","status":"draft"}`))
	seedStateExchange(t, tr, "1", "GET", "https://api.single.test/v1/tickets/tkt_1",
		singleAuth, nil, 200, nil, []byte(`{"ticket_id":"tkt_1","status":"completed"}`))

	// Host 2 (multi.test): two actors + two live SessionVault jars (+ one out-of-scope jar).
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "alice_jar", Jar: "normal", Sites: []string{"api.multi.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: aliceCookie, Domain: "api.multi.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "bob_jar", Jar: "incognito", Sites: []string{"*.multi.test"},
		Tokens: []SessionToken{{Host: "api.multi.test", Name: "Authorization", Value: "Bearer " + bobCookie}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "foreign_jar", Jar: "normal", Sites: []string{"other.invalid"},
		Cookies: []SessionCookie{{Name: "sid", Value: foreignCookie, Domain: "other.invalid", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}

	multiAlice := http.Header{"Authorization": {"Bearer " + aliceJWT}, "Content-Type": {"application/json"}}
	multiBob := http.Header{"Authorization": {"Bearer " + bobJWT}, "Content-Type": {"application/json"}}
	multiCreate := seedStateExchange(t, tr, "1", "POST", "https://api.multi.test/v1/orders",
		multiAlice, []byte(`{"item":"desk"}`),
		201, nil, []byte(`{"order_id":"ord_9","status":"draft"}`))
	multiBobMut := seedStateExchange(t, tr, "1", "PATCH", "https://api.multi.test/v1/orders/ord_9",
		multiBob, []byte(`{"status":"approved"}`),
		200, nil, []byte(`{"order_id":"ord_9","status":"approved"}`))

	singleRep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "single.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("single StateTwin: %v", err)
	}
	multiRep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "multi.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("multi StateTwin: %v", err)
	}

	// Secret/PII exclusion across both reports.
	for name, rep := range map[string]StateTwinReport{"single": singleRep, "multi": multiRep} {
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		s := string(raw)
		for _, forbidden := range []string{aliceJWT, bobJWT, aliceCookie, bobCookie, foreignCookie, secretPassword, "foreign_jar"} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("%s report leaked forbidden secret/jar %q: %s", name, forbidden, s)
			}
		}
	}

	var sawSingleSkip, sawRace, sawMassAssign, sawPassiveNil bool
	for _, c := range singleRep.Candidates {
		switch {
		case c.Kind == "workflow_step_skip" && c.Subtype == "direct_terminal_jump" && c.SampleID == jumpOrd:
			sawSingleSkip = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("workflow_step_skip missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "RawHTTP" || p.ExchangeID != jumpOrd || p.Route != "PATCH /v1/orders/{id}" || p.Objective == "" {
				t.Errorf("single-actor workflow_step_skip SuggestedProbe = %+v", p)
			}
			if !slices.Equal(p.RelatedIDs, []string{createOrd}) {
				t.Errorf("workflow_step_skip RelatedIDs = %v, want [%s]", p.RelatedIDs, createOrd)
			}
			if len(p.SessionJars) != 0 || p.Concurrency != 0 || len(p.CandidateFields) != 0 {
				t.Errorf("unexpected extra fields on single workflow_step_skip probe: %+v", p)
			}

		case c.Kind == "workflow_step_skip" && c.Subtype == "multi_step_lifecycle" && c.RoutePattern == "/v1/tickets":
			sawPassiveNil = true
			if c.SuggestedProbe != nil {
				t.Errorf("read-only GET lifecycle must not emit SuggestedProbe: %+v", c.SuggestedProbe)
			}

		case c.Kind == "race_window_candidate" && c.SampleID == withdrawEx:
			sawRace = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("race_window_candidate missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "RaceHTTP" || p.ExchangeID != withdrawEx || p.Concurrency != stDefaultRaceConcurrency || p.Route != "POST /v1/wallets/{id}/withdraw" || p.Objective == "" {
				t.Errorf("race_window_candidate SuggestedProbe = %+v", p)
			}

		case c.Kind == "mass_assignment_candidate" && c.SampleID == patchUserEx:
			sawMassAssign = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("mass_assignment_candidate missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "RawHTTP" || p.ExchangeID != patchUserEx || p.Route != "PATCH /v1/users/{id}" || p.Objective == "" {
				t.Errorf("mass_assignment_candidate SuggestedProbe = %+v", p)
			}
			wantFields := []string{"credits", "is_admin", "role"}
			if !slices.Equal(p.CandidateFields, wantFields) {
				t.Errorf("mass_assignment_candidate CandidateFields = %v, want %v", p.CandidateFields, wantFields)
			}
		}
	}
	if !sawSingleSkip || !sawRace || !sawMassAssign || !sawPassiveNil {
		t.Fatalf("missing single.test assertions: skip=%v race=%v mass=%v passiveNil=%v cands=%+v",
			sawSingleSkip, sawRace, sawMassAssign, sawPassiveNil, singleRep.Candidates)
	}

	var sawCrossActor, sawMultiSkip bool
	for _, c := range multiRep.Candidates {
		switch {
		case c.Kind == "cross_actor_state_mutation" && c.Subtype == "cross_actor_2xx_overlap" && c.SampleID == multiBobMut:
			sawCrossActor = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("cross_actor_state_mutation missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "AuthMatrix" || p.ExchangeID != multiBobMut || p.Route != "PATCH /v1/orders/{id}" || p.Objective == "" {
				t.Errorf("cross_actor SuggestedProbe = %+v", p)
			}
			if !slices.Equal(p.RelatedIDs, []string{multiCreate}) {
				t.Errorf("cross_actor RelatedIDs = %v, want [%s]", p.RelatedIDs, multiCreate)
			}
			if !slices.Equal(p.SessionJars, []string{"alice_jar", "bob_jar"}) {
				t.Errorf("cross_actor SessionJars = %v, want [alice_jar bob_jar]", p.SessionJars)
			}

		case c.Kind == "workflow_step_skip" && c.Subtype == "direct_terminal_jump" && c.SampleID == multiBobMut:
			sawMultiSkip = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("multi-actor workflow_step_skip missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "AuthMatrix" || p.ExchangeID != multiBobMut || !slices.Equal(p.SessionJars, []string{"alice_jar", "bob_jar"}) {
				t.Errorf("multi-actor workflow_step_skip SuggestedProbe = %+v", p)
			}
		}
	}
	if !sawCrossActor || !sawMultiSkip {
		t.Fatalf("missing multi.test assertions: crossActor=%v multiSkip=%v cands=%+v",
			sawCrossActor, sawMultiSkip, multiRep.Candidates)
	}
}

func TestStateTwinPassiveSignalSurfacingAllKinds(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	const (
		aliceSecret = "ALICE_PASSIVE_SECRET_TOKEN_1234"
		bobSecret   = "BOB_PASSIVE_SECRET_TOKEN_5678"
		jarSecret   = "VAULT_PASSIVE_COOKIE_SECRET_9999"
	)
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "bob_session", Jar: "incognito", Sites: []string{"api.auto.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: jarSecret, Domain: "api.auto.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}

	alice := http.Header{"Authorization": {"Bearer " + aliceSecret}, "Content-Type": {"application/json"}}
	bob := http.Header{"Authorization": {"Bearer " + bobSecret}, "Content-Type": {"application/json"}}

	// 1. Workflow direct terminal jump + cross-actor 2xx overlap on ord_10.
	seedStateExchange(t, tr, "5", "POST", "https://api.auto.test/v1/orders",
		alice, []byte(`{"item":"book"}`),
		201, nil, []byte(`{"order_id":"ord_10","status":"draft"}`))
	jumpMutEx := seedStateExchange(t, tr, "5", "PATCH", "https://api.auto.test/v1/orders/ord_10",
		bob, []byte(`{"status":"shipped"}`),
		200, nil, []byte(`{"order_id":"ord_10","status":"shipped"}`))

	// 2. Race window candidate on wal_5.
	seedStateExchange(t, tr, "5", "GET", "https://api.auto.test/v1/wallets/wal_5",
		alice, nil, 200, nil, []byte(`{"wallet_id":"wal_5","balance":500}`))
	raceEx := seedStateExchange(t, tr, "5", "POST", "https://api.auto.test/v1/wallets/wal_5/withdraw",
		alice, []byte(`{"amount":50}`),
		200, nil, []byte(`{"wallet_id":"wal_5","balance":450}`))

	// 3. Mass assignment candidate on users/99.
	seedStateExchange(t, tr, "5", "GET", "https://api.auto.test/v1/users/99",
		alice, nil, 200, nil, []byte(`{"id":99,"name":"alice","role":"member","is_admin":false,"verified":false}`))
	massEx := seedStateExchange(t, tr, "5", "PATCH", "https://api.auto.test/v1/users/99",
		alice, []byte(`{"name":"alice_updated"}`),
		200, nil, []byte(`{"id":99,"name":"alice_updated","role":"member","is_admin":false,"verified":false}`))

	rep, err := tr.SignalsForTasks(context.Background(), SignalOptions{
		Host:              "auto.test",
		IncludeSubdomains: true,
		Limit:             50,
	}, []int64{5})
	if err != nil {
		t.Fatalf("SignalsForTasks: %v", err)
	}

	raw, _ := json.Marshal(rep)
	for _, secret := range []string{aliceSecret, bobSecret, jarSecret} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("Signals leaked secret %q: %s", secret, string(raw))
		}
	}

	byKind := map[string]PassiveSignal{}
	for _, sig := range rep.Signals {
		if sig.Context != "state_twin" {
			continue
		}
		if sig.Severity != "high" && sig.Severity != "medium" {
			t.Errorf("state_twin passive signal emitted non-high/medium severity: %+v", sig)
		}
		if sig.Host != "api.auto.test" {
			t.Errorf("state_twin passive signal host = %q, want api.auto.test", sig.Host)
		}
		if _, exists := byKind[sig.Kind]; !exists {
			byKind[sig.Kind] = sig
		}
	}

	// Verify all 4 STATEFUL_*_CANDIDATE kinds surfaced automatically.
	if s, ok := byKind["STATEFUL_WORKFLOW_SKIP_CANDIDATE"]; !ok {
		t.Errorf("missing STATEFUL_WORKFLOW_SKIP_CANDIDATE in %+v", rep.Signals)
	} else {
		if s.SampleID != jumpMutEx || s.Method != "PATCH" || s.Template != "/v1/orders/{id}" {
			t.Errorf("unexpected workflow skip signal: %+v", s)
		}
		for _, want := range []string{"recommended_tool=AuthMatrix", "sample_id=" + jumpMutEx, "transition=status=draft->status=shipped", "session_jars=bob_session"} {
			if !strings.Contains(s.Detail, want) {
				t.Errorf("workflow skip detail %q missing %q", s.Detail, want)
			}
		}
	}

	if s, ok := byKind["STATEFUL_RACE_WINDOW_CANDIDATE"]; !ok {
		t.Errorf("missing STATEFUL_RACE_WINDOW_CANDIDATE in %+v", rep.Signals)
	} else {
		if s.SampleID != raceEx || s.Method != "POST" || s.Template != "/v1/wallets/{id}/withdraw" || s.Severity != "high" {
			t.Errorf("unexpected race signal: %+v", s)
		}
		for _, want := range []string{"recommended_tool=RaceHTTP", "sample_id=" + raceEx, "balance: 500 -> 450 (-50)"} {
			if !strings.Contains(s.Detail, want) {
				t.Errorf("race detail %q missing %q", s.Detail, want)
			}
		}
	}

	if s, ok := byKind["STATEFUL_MASS_ASSIGNMENT_CANDIDATE"]; !ok {
		t.Errorf("missing STATEFUL_MASS_ASSIGNMENT_CANDIDATE in %+v", rep.Signals)
	} else {
		if s.SampleID != massEx || s.Method != "PATCH" || s.Template != "/v1/users/{id}" || s.Severity != "high" {
			t.Errorf("unexpected mass assignment signal: %+v", s)
		}
		for _, want := range []string{"recommended_tool=RawHTTP", "sample_id=" + massEx, "fields=is_admin,role,verified"} {
			if !strings.Contains(s.Detail, want) {
				t.Errorf("mass assignment detail %q missing %q", s.Detail, want)
			}
		}
	}

	if s, ok := byKind["STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE"]; !ok {
		t.Errorf("missing STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE in %+v", rep.Signals)
	} else {
		if s.SampleID != jumpMutEx || s.Severity != "high" {
			t.Errorf("unexpected cross actor signal: %+v", s)
		}
		for _, want := range []string{"recommended_tool=AuthMatrix", "sample_id=" + jumpMutEx, "session_jars=bob_session"} {
			if !strings.Contains(s.Detail, want) {
				t.Errorf("cross actor detail %q missing %q", s.Detail, want)
			}
		}
	}
}

func TestStateTwinPassiveSignalsScopingIsolationAndCacheInvalidation(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer task11-actor-token"}, "Content-Type": {"application/json"}}
	bob := http.Header{"Authorization": {"Bearer task22-actor-token"}, "Content-Type": {"application/json"}}

	// Task 11 creates ord_1 on api.scope.test (port 443).
	seedStateExchange(t, tr, "11", "POST", "https://api.scope.test/v1/orders",
		alice, []byte(`{"item":"a"}`), 201, nil, []byte(`{"order_id":"ord_1","status":"draft"}`))
	// Task 22 mutates ord_1 on api.scope.test AND runs a wallet withdraw on api.scope.test:8443.
	task22PatchEx := seedStateExchange(t, tr, "22", "PATCH", "https://api.scope.test/v1/orders/ord_1",
		bob, []byte(`{"status":"shipped"}`), 200, nil, []byte(`{"order_id":"ord_1","status":"shipped"}`))
	seedStateExchange(t, tr, "22", "POST", "https://api.scope.test:8443/v1/wallets/wal_8443/withdraw",
		bob, []byte(`{"amount":10}`), 200, nil, []byte(`{"wallet_id":"wal_8443","balance":90}`))

	// 1. Task 11 must NOT see Task 22's jump or cross-actor mutation (zero cross-task bleed!).
	rep11, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test", Limit: 50}, []int64{11})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep11.Signals {
		if s.SampleID == task22PatchEx ||
			strings.Contains(s.Detail, "shipped") ||
			s.Kind == "STATEFUL_WORKFLOW_SKIP_CANDIDATE" ||
			s.Kind == "STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE" {
			t.Fatalf("task 11 saw task 22 state_twin signal: %+v", s)
		}
	}

	// 2. IncludeSubdomains=false on scope.test must NOT include api.scope.test.
	repExact, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "scope.test", IncludeSubdomains: false, Limit: 50}, []int64{22})
	if err != nil {
		t.Fatal(err)
	}
	if repExact.Scanned != 0 || len(repExact.Signals) != 0 {
		t.Fatalf("exact scope.test unexpectedly matched subdomain: %+v", repExact)
	}

	// 3. Port 8443 filter sees ONLY port 8443 wallet withdraw, not port 443 orders.
	repPort, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test:8443", Limit: 50}, []int64{22})
	if err != nil {
		t.Fatal(err)
	}
	var saw8443Race bool
	for _, s := range repPort.Signals {
		if s.Context != "state_twin" {
			continue
		}
		if s.Host != "api.scope.test:8443" {
			t.Errorf("port-scoped signal host = %q, want api.scope.test:8443", s.Host)
		}
		if strings.Contains(s.Template, "/orders") {
			t.Errorf("port 8443 scan leaked port 443 /orders signal: %+v", s)
		}
		if s.Kind == "STATEFUL_RACE_WINDOW_CANDIDATE" {
			saw8443Race = true
		}
	}
	if !saw8443Race {
		t.Fatalf("expected port 8443 race signal, got %+v", repPort.Signals)
	}

	// 4. Cache invalidation when new traffic arrives AND when a live SessionVault jar is added.
	// Prime cache for Task 11 on api.scope.test (currently 0 workflow skip / cross-actor signals).
	rep11Warm, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test", Limit: 50}, []int64{11})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep11Warm.Signals {
		if s.Kind == "STATEFUL_WORKFLOW_SKIP_CANDIDATE" || s.Kind == "STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE" {
			t.Fatalf("unexpected cached state_twin signal before mutation: %+v", s)
		}
	}

	// Record a new mutation for Task 11 -> cache MUST invalidate and surface the workflow skip.
	seedStateExchange(t, tr, "11", "PATCH", "https://api.scope.test/v1/orders/ord_1",
		alice, []byte(`{"status":"shipped"}`), 200, nil, []byte(`{"order_id":"ord_1","status":"shipped"}`))
	rep11AfterTraffic, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test", Limit: 50}, []int64{11})
	if err != nil {
		t.Fatal(err)
	}
	var sawSkipAfterTraffic, sawJarBeforeUpsert bool
	for _, s := range rep11AfterTraffic.Signals {
		if s.Context == "state_twin" && s.Kind == "STATEFUL_WORKFLOW_SKIP_CANDIDATE" {
			sawSkipAfterTraffic = true
		}
		if s.Context == "state_twin" && strings.Contains(s.Detail, "live_scope_jar") {
			sawJarBeforeUpsert = true
		}
	}
	if !sawSkipAfterTraffic || sawJarBeforeUpsert {
		t.Fatalf("after new traffic: skip=%v jarBefore=%v signals=%+v", sawSkipAfterTraffic, sawJarBeforeUpsert, rep11AfterTraffic.Signals)
	}

	// Upsert a host-matched SessionVault jar -> cache MUST invalidate via SessionVault.Generation()!
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "live_scope_jar", Jar: "incognito", Sites: []string{"api.scope.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: "LIVE_SCOPE_SECRET_987654", Domain: "api.scope.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}
	rep11AfterJar, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test", Limit: 50}, []int64{11})
	if err != nil {
		t.Fatal(err)
	}
	var sawCrossAfterJar bool
	for _, s := range rep11AfterJar.Signals {
		if s.Context == "state_twin" && s.Kind == "STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE" && strings.Contains(s.Detail, "session_jars=live_scope_jar") {
			sawCrossAfterJar = true
		}
	}
	if !sawCrossAfterJar {
		t.Fatalf("SessionVault upsert did not invalidate Signals cache or surface live_scope_jar: %+v", rep11AfterJar.Signals)
	}
}

func TestStateTwinPassiveSignalsBoundedDeterministicAndZeroFalsePositives(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-cap-passive"}, "Content-Type": {"application/json"}}

	// 1. Seed 14 distinct high/medium state-twin routes -> state_twin passive signals capped at stMaxPassiveSignals (8).
	for i := 1; i <= 14; i++ {
		base := fmt.Sprintf("https://api.capped.test/v1/wallets%02d/wal_%02d", i, i)
		seedStateExchange(t, tr, "1", "GET", base, alice, nil, 200, nil,
			[]byte(fmt.Sprintf(`{"wallet_id":"wal_%02d","balance":100}`, i)))
		seedStateExchange(t, tr, "1", "POST", base+"/withdraw", alice, []byte(`{"amount":10}`), 200, nil,
			[]byte(fmt.Sprintf(`{"wallet_id":"wal_%02d","balance":90}`, i)))
	}

	var baseline []byte
	for run := range 5 {
		tr.clearSignalCache()
		rep, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.capped.test", Limit: 50}, []int64{1})
		if err != nil {
			t.Fatal(err)
		}
		var stSigs []PassiveSignal
		for _, s := range rep.Signals {
			if s.Context == "state_twin" {
				stSigs = append(stSigs, s)
			}
		}
		if len(stSigs) != stMaxPassiveSignals {
			t.Fatalf("run %d: got %d state_twin signals, want exact cap %d", run, len(stSigs), stMaxPassiveSignals)
		}
		raw, _ := json.Marshal(stSigs)
		if run == 0 {
			baseline = raw
		} else if !bytes.Equal(baseline, raw) {
			t.Fatalf("run %d non-deterministic state_twin passive signals:\nwant=%s\ngot=%s", run, baseline, raw)
		}
	}

	// 2. Normal read-only HTML/JSON pages and benign POST /api/login must produce ZERO state_twin false positives.
	for i := range 5 {
		seedStateExchange(t, tr, "1", "GET", fmt.Sprintf("https://clean.site.test/page/%d", i),
			nil, nil, 200, http.Header{"Content-Type": {"text/html"}},
			[]byte(`<html><body><h1>Hello World</h1></body></html>`))
	}
	seedStateExchange(t, tr, "1", "GET", "https://clean.site.test/api/catalog",
		nil, nil, 200, http.Header{"Content-Type": {"application/json"}},
		[]byte(`{"items":[{"sku":"abc","title":"Mug"}]}`))
	seedStateExchange(t, tr, "1", "POST", "https://clean.site.test/api/login",
		http.Header{"Content-Type": {"application/json"}}, []byte(`{"username":"alice"}`),
		200, http.Header{"Content-Type": {"application/json"}}, []byte(`{"ok":true}`))

	cleanRep, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "clean.site.test", Limit: 50}, []int64{1})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range cleanRep.Signals {
		if s.Context == "state_twin" {
			t.Fatalf("benign traffic produced false-positive state_twin signal: %+v", s)
		}
	}
}
