package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestScoutIntent(t *testing.T) {
	t.Parallel()
	node := func(origin string, payload map[string]any) *db.Node {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return &db.Node{Origin: origin, Payload: raw}
	}
	for _, summary := range []string{
		"Enumerate the routes of http://shop.example/ with the common wordlist",
		"Perform initial reconnaissance of admin.example.com: technologies, headers and robots.txt",
		"Run a port scan of 10.0.0.5",
		"Map the attack surface of http://login.example:8080/",
		"Subdomain enumeration for example.com",
		"[recon] Fingerprint the web server and its versions",
		"Crawl the public pages and collect the JavaScript files",
		"Identify the open ports and services of 10.0.0.0/28",
	} {
		if !ScoutIntent(node("planner", map[string]any{"summary": summary, "asset_ids": []int{4}})) {
			t.Errorf("not taken as reconnaissance: %q", summary)
		}
	}
	for _, summary := range []string{
		"",
		"Complete the task goal: get the flag",
		"Look at the shop",
		"Exploit the SQL injection in /search",
		"Enumerate the routes, then exploit what is open",
		"Enumerate user ids on /api/orders to read other accounts",
		"Enumerate valid usernames through the password reset",
		"Discover hidden parameters and test them for SSRF",
		"Map the upload form and try a webshell",
		"Fingerprint the version and verify CVE-2021-41773",
		"Confirm the finding on /admin",
		"Use the credentials that recon found to log in",
		"Continue the chain from the leaked token to a shell",
		"Map the admin panel after login",
		"Crawl http://shop.example/admin with the session of alice",
		"Enumerate the GraphQL schema by introspection",
		"Race the coupon route",
		"Reproduce the finding from a clean state",
		"Brute-force the directory listing",
	} {
		if ScoutIntent(node("planner", map[string]any{"summary": summary})) {
			t.Errorf("taken as reconnaissance: %q", summary)
		}
	}
	const recon = "Enumerate the routes of http://shop.example/"
	for _, origin := range []string{"", "human", "seed", db.OriginTournament, "work#1"} {
		if ScoutIntent(node(origin, map[string]any{"summary": recon})) {
			t.Errorf("origin %q taken as reconnaissance", origin)
		}
	}
	for _, key := range scoutPayloadKeys {
		if ScoutIntent(node("planner", map[string]any{"summary": recon, key: []any{"x"}})) {
			t.Errorf("an intent with %s taken as reconnaissance", key)
		}
	}
	if ScoutIntent(node("planner", map[string]any{"summary": recon, "vuln_class": "xss"})) {
		t.Error("an intent with a vulnerability class taken as reconnaissance")
	}
	if ScoutIntent(nil) || ScoutIntent(&db.Node{Origin: "planner", Payload: []byte("x")}) {
		t.Error("an unreadable intent taken as reconnaissance")
	}
}
