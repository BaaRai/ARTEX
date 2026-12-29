package db

import (
	"strconv"
	"testing"
)

// A host with an A and a CNAME record has two subdomain rows. The tree must hang
// the host's service under the same row every time: the list filter rebuilds the
// tree, so another choice there leaves the clicked node without any finding.
func TestFindingAssetScopeStableForHostWithTwoRecordTypes(t *testing.T) {
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	const root = "two-records.example"
	const host = "api.two-records.example"
	t.Cleanup(func() { cleanupTreeFixtures(d, task.ID, root) })

	store := d.Assets()
	if _, err := store.UpsertSubdomain(UpsertSubdomainReq{Domain: host, RecordType: "A", RecordValue: []string{"192.0.2.10"}, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertSubdomain(UpsertSubdomainReq{Domain: host, RecordType: "CNAME", RecordValue: []string{"edge.two-records.example"}, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	service := seedTreeAsset(t, d, "service", map[string]any{
		"domain": host, "root_domain": root, "url": "https://" + host, "port": 443, "service_type": "http",
	})
	if _, err := d.AddFinding(task.ID, 0, "XSS", "reflected XSS", "high", "s", "e", "w", []int64{service}); err != nil {
		t.Fatal(err)
	}

	filter := FindingFilter{TaskID: strconv.FormatInt(task.ID, 10)}
	empty := 0
	const rounds = 40
	for range rounds {
		tree, err := d.BuildFindingAssetTree(filter)
		if err != nil {
			t.Fatal(err)
		}
		node := nodeByKey(tree, nodeByKey(tree, assetKey(service)).Parent)
		if node == nil || node.Label != host || node.Total != 1 {
			t.Fatalf("host node = %+v, want %s with one finding", node, host)
		}
		clicked := filter
		clicked.AssetScope = node.Key
		_, total, err := d.ListFindingsPage(clicked, 1, 20)
		if err != nil {
			t.Fatal(err)
		}
		if total != node.Total {
			empty++
		}
	}
	if empty > 0 {
		t.Fatalf("the tree shows 1 finding on %s, but selecting it lists 0 findings in %d of %d tries", host, empty, rounds)
	}
}

// The endpoint on port 8443 belongs to the service on port 8443, also when
// another finding already loaded a different service of the same host.
func TestFindingAssetTreeKeepsEndpointUnderItsOwnPort(t *testing.T) {
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	const root = "two-ports.example"
	const host = "api.two-ports.example"
	t.Cleanup(func() { cleanupTreeFixtures(d, task.ID, root) })

	web := seedTreeAsset(t, d, "service", map[string]any{
		"domain": host, "root_domain": root, "url": "https://" + host, "port": 443, "service_type": "http",
	})
	admin := seedTreeAsset(t, d, "service", map[string]any{
		"domain": host, "root_domain": root, "url": "https://" + host + ":8443", "port": 8443, "service_type": "http",
	})
	login := seedTreeAsset(t, d, "endpoint", map[string]any{
		"domain": host, "root_domain": root, "url": "https://" + host + ":8443/login", "port": 8443, "method": "POST",
	})
	filter := FindingFilter{TaskID: strconv.FormatInt(task.ID, 10)}
	if _, err := d.AddFinding(task.ID, 0, "SQLi", "login on 8443", "critical", "s", "e", "w", []int64{login}); err != nil {
		t.Fatal(err)
	}
	tree, err := d.BuildFindingAssetTree(filter)
	if err != nil {
		t.Fatal(err)
	}
	if got := nodeByKey(tree, assetKey(login)).Parent; got != assetKey(admin) {
		t.Fatalf("with one finding: endpoint parent = %s, want %s", got, assetKey(admin))
	}

	if _, err := d.AddFinding(task.ID, 0, "Info", "banner on 443", "low", "s", "e", "w", []int64{web}); err != nil {
		t.Fatal(err)
	}
	if tree, err = d.BuildFindingAssetTree(filter); err != nil {
		t.Fatal(err)
	}
	webNode := nodeByKey(tree, assetKey(web))
	if got := nodeByKey(tree, assetKey(login)).Parent; got != assetKey(admin) {
		t.Errorf("after a finding on port 443: the 8443 endpoint moved to %s, want %s", got, assetKey(admin))
	}
	if webNode.Total != 1 || webNode.Critical != 0 {
		t.Errorf("service on 443: total=%d critical=%d, want 1 and 0", webNode.Total, webNode.Critical)
	}
	if nodeByKey(tree, assetKey(admin)) == nil {
		t.Errorf("service on 8443 is missing from the tree")
	}
}
