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
	t.Cleanup(func() {
		cleanupTreeFixtures(d, task.ID, root)
		d.Exec(`DELETE FROM assets WHERE type='ip' AND ip='192.0.2.10' AND bound_domains <@ ARRAY[$1]::text[]`, host) //nolint:errcheck
	})

	store := d.Assets()
	if _, err := store.UpsertSubdomain(UpsertSubdomainReq{Domain: host, RecordType: "A", RecordValue: []string{"192.0.2.10"}, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	highest, err := store.UpsertSubdomain(UpsertSubdomainReq{Domain: host, RecordType: "CNAME", RecordValue: []string{"edge.two-records.example"}, TaskID: task.ID})
	if err != nil {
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
		if node.Key != assetKey(highest) {
			t.Fatalf("host node = %s, want the row with the highest ID, %s", node.Key, assetKey(highest))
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

// An endpoint without a service on its own port stays under the service that a
// finding already loaded. Fetching the other services of the host for one
// endpoint must not move the others.
func TestFindingAssetTreeKeepsLoadedServiceAsFallback(t *testing.T) {
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	const root = "fallback.example"
	const host = "api.fallback.example"
	t.Cleanup(func() { cleanupTreeFixtures(d, task.ID, root) })

	service := func(port int) int64 {
		return seedTreeAsset(t, d, "service", map[string]any{
			"domain": host, "root_domain": root, "url": "https://" + host + ":" + strconv.Itoa(port), "port": port, "service_type": "http",
		})
	}
	endpoint := func(url string, port any) int64 {
		return seedTreeAsset(t, d, "endpoint", map[string]any{
			"domain": host, "root_domain": root, "url": url, "port": port, "method": "GET",
		})
	}
	loaded, own, highest := service(443), service(8443), service(9443)
	socket := endpoint("wss://"+host+"/socket", nil) // the port stays unknown
	plain := endpoint("http://"+host+"/plain", 80)   // no service on this port
	login := endpoint("https://"+host+":8443/login", 8443)

	parents := map[int64]int64{}
	for _, step := range []struct{ asset, parent int64 }{{socket, loaded}, {plain, loaded}, {login, own}} {
		if len(parents) == 0 {
			if _, err := d.AddFinding(task.ID, 0, "Info", "banner", "low", "s", "e", "w", []int64{loaded}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := d.AddFinding(task.ID, 0, "Info", "finding "+strconv.FormatInt(step.asset, 10), "low", "s", "e", "w", []int64{step.asset}); err != nil {
			t.Fatal(err)
		}
		parents[step.asset] = step.parent
		tree, err := d.BuildFindingAssetTree(FindingFilter{TaskID: strconv.FormatInt(task.ID, 10)})
		if err != nil {
			t.Fatal(err)
		}
		for asset, parent := range parents {
			if got := nodeByKey(tree, assetKey(asset)).Parent; got != assetKey(parent) {
				t.Errorf("%d endpoints: parent of %s = %s, want %s", len(parents), assetKey(asset), got, assetKey(parent))
			}
		}
		if nodeByKey(tree, assetKey(highest)) != nil {
			t.Errorf("%d endpoints: the service on 9443 has no finding and must not be in the tree", len(parents))
		}
	}
}

// A service fetched for the port of one endpoint may have no known port itself.
// It must not become the parent of another endpoint whose port is unknown.
func TestFindingAssetTreeFetchedServiceWithoutPort(t *testing.T) {
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	const root = "no-port.example"
	const host = "api.no-port.example"
	t.Cleanup(func() { cleanupTreeFixtures(d, task.ID, root) })

	seed := func(kind, url string, port any) int64 {
		cols := map[string]any{"domain": host, "root_domain": root, "url": url, "port": port}
		if kind == "service" {
			cols["service_type"] = "http"
		} else {
			cols["method"] = "GET"
		}
		return seedTreeAsset(t, d, kind, cols)
	}
	loaded := seed("service", "https://"+host, 443)
	unknown := seed("service", "tcp://"+host, nil)
	socket := seed("endpoint", "wss://"+host+"/socket", nil)
	login := seed("endpoint", "https://"+host+":8443/login", 8443) // its port has no service
	for _, id := range []int64{loaded, socket, login} {
		if _, err := d.AddFinding(task.ID, 0, "Info", "finding "+strconv.FormatInt(id, 10), "low", "s", "e", "w", []int64{id}); err != nil {
			t.Fatal(err)
		}
	}
	tree, err := d.BuildFindingAssetTree(FindingFilter{TaskID: strconv.FormatInt(task.ID, 10)})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{socket, login} {
		if got := nodeByKey(tree, assetKey(id)).Parent; got != assetKey(loaded) {
			t.Errorf("parent of %s = %s, want %s", assetKey(id), got, assetKey(loaded))
		}
	}
	if nodeByKey(tree, assetKey(unknown)) != nil {
		t.Error("the service without a port has no finding and must not be in the tree")
	}
}

// A host can have an HTTP and an HTTPS service on one port. The endpoint stays
// under the one that a finding already loaded. A finding on another port fetches
// the second one, which must not replace it, whichever of the two has the higher
// ID.
func TestFindingAssetTreeFetchedServiceKeepsLoadedOneOnSamePort(t *testing.T) {
	for _, tc := range []struct {
		name    string
		schemes []string // in the order of their IDs
	}{
		{"http has the higher ID", []string{"https", "http"}},
		{"https has the higher ID", []string{"http", "https"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := openTargetDB(t)
			task := targetTask(t, d, TaskCreateOptions{})
			const root = "same-port.example"
			const host = "api.same-port.example"
			t.Cleanup(func() { cleanupTreeFixtures(d, task.ID, root) })

			seed := func(kind, url string, port int) int64 {
				cols := map[string]any{"domain": host, "root_domain": root, "url": url, "port": port}
				if kind == "service" {
					cols["service_type"] = "http"
				} else {
					cols["method"] = "GET"
				}
				return seedTreeAsset(t, d, kind, cols)
			}
			services := map[string]int64{}
			for _, scheme := range tc.schemes {
				services[scheme] = seed("service", scheme+"://"+host+":443", 443)
			}
			admin := seed("service", "https://"+host+":8443", 8443)
			page := seed("endpoint", "https://"+host+"/page", 443)
			login := seed("endpoint", "https://"+host+":8443/login", 8443)

			check := func(step string, parents map[int64]int64) {
				t.Helper()
				tree, err := d.BuildFindingAssetTree(FindingFilter{TaskID: strconv.FormatInt(task.ID, 10)})
				if err != nil {
					t.Fatal(err)
				}
				for asset, parent := range parents {
					if got := nodeByKey(tree, assetKey(asset)).Parent; got != assetKey(parent) {
						t.Errorf("%s: parent of %s = %s, want %s", step, assetKey(asset), got, assetKey(parent))
					}
				}
				if nodeByKey(tree, assetKey(services["http"])) != nil {
					t.Errorf("%s: the HTTP service has no finding and must not be in the tree", step)
				}
			}
			find := func(id int64) {
				t.Helper()
				if _, err := d.AddFinding(task.ID, 0, "Info", "finding "+strconv.FormatInt(id, 10), "low", "s", "e", "w", []int64{id}); err != nil {
					t.Fatal(err)
				}
			}
			find(services["https"])
			find(page)
			check("findings on port 443", map[int64]int64{page: services["https"]})
			find(login)
			check("after a finding on port 8443", map[int64]int64{page: services["https"], login: admin})
		})
	}
}

// A row can lack the port although its URL has one, for example restored data.
// It still belongs to the port in the URL: a second service on that port is not
// fetched and cannot take the endpoint, in the tree and in the coverage graph.
func TestServiceWithoutStoredPortUsesPortOfURL(t *testing.T) {
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	const root = "url-port.example"
	const host = "api.url-port.example"
	t.Cleanup(func() { cleanupTreeFixtures(d, task.ID, root) })

	if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES ($1,'subdomain',$2,'manual')`, task.ID, host); err != nil {
		t.Fatal(err)
	}

	seed := func(kind, url string, port any) int64 {
		cols := map[string]any{"domain": host, "root_domain": root, "url": url, "port": port}
		if kind == "service" {
			cols["service_type"] = "http"
		} else {
			cols["method"] = "GET"
		}
		return seedTreeAsset(t, d, kind, cols)
	}
	standard := seed("service", "https://"+host, nil)
	seed("service", "http://"+host+":8443", 8443) // has no finding, and the graph prefers the higher ID
	loaded := seed("service", "https://"+host+":8443", nil)
	other := seed("service", "https://"+host+":9443", 9443)
	parents := map[int64]int64{
		seed("endpoint", "https://"+host+"/page", 443):        standard,
		seed("endpoint", "https://"+host+":8443/login", 8443): loaded,
		seed("endpoint", "https://"+host+":8443/admin", nil):  loaded,
		seed("endpoint", "https://"+host+":9443/", 9443):      other,
	}
	found := []int64{standard, loaded, other}
	for endpoint := range parents {
		found = append(found, endpoint)
	}
	for _, id := range found {
		if _, err := d.AddFinding(task.ID, 0, "Info", "finding "+strconv.FormatInt(id, 10), "low", "s", "e", "w", []int64{id}); err != nil {
			t.Fatal(err)
		}
	}

	tree, err := d.BuildFindingAssetTree(FindingFilter{TaskID: strconv.FormatInt(task.ID, 10)})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := d.Assets().BuildCoverageGraph(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	inGraph := map[string]string{}
	for _, e := range graph.Edges {
		inGraph[e.Src] = e.Dst
	}
	for endpoint, service := range parents {
		if got := nodeByKey(tree, assetKey(endpoint)).Parent; got != assetKey(service) {
			t.Errorf("tree: parent of %s = %s, want %s", assetKey(endpoint), got, assetKey(service))
		}
		if got := inGraph[assetKey(endpoint)]; got != assetKey(service) {
			t.Errorf("coverage graph: parent of %s = %q, want %s", assetKey(endpoint), got, assetKey(service))
		}
	}
}

func TestHostPortOf(t *testing.T) {
	for _, tc := range []struct {
		domain, ip, url string
		port            int
		wantHost        string
		wantPort        int
	}{
		{"a.example", "", "https://a.example:8443", 8443, "a.example", 8443},
		{"a.example", "", "https://a.example:8443", 0, "a.example", 8443},
		{"a.example", "", "https://a.example/x", 0, "a.example", 443},
		{"a.example", "", "http://a.example", 0, "a.example", 80},
		{"a.example", "", "https://a.example:8443", 9000, "a.example", 9000}, // the stored port wins
		{"a.example", "192.0.2.1", "https://192.0.2.1:8443", 0, "a.example", 8443},
		{"a.example", "", "wss://a.example/x", 0, "a.example", 0},
		{"a.example", "", "wss://a.example:8443/x", 0, "a.example", 8443},
		{"a.example", "", "https://a.example:bad", 0, "a.example", 0},
		{"a.example", "", "", 0, "a.example", 0},
		{"", "", "https://A.example:8443", 0, "a.example", 8443},
		{"", "", "https://[2001:db8::1]:8443", 0, "2001:db8::1", 8443},
		{"", "192.0.2.1", "", 22, "192.0.2.1", 22},
		{"", "192.0.2.1", "", 0, "192.0.2.1", 0},
	} {
		host, port := hostPortOf(&CoverageGraphNode{Domain: tc.domain, IP: tc.ip, URL: tc.url, Port: tc.port})
		if host != tc.wantHost || port != tc.wantPort {
			t.Errorf("hostPortOf(%q, %q, %q, %d) = %q, %d, want %q, %d", tc.domain, tc.ip, tc.url, tc.port, host, port, tc.wantHost, tc.wantPort)
		}
	}
}
