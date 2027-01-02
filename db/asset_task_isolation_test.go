package db

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A URL is one row in assets. A task that registers a URL of another task gets
// neither the stored credentials of that task nor the row in its own IP scope.
func TestRegisteredURLStaysWithItsTask(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("shared-url-%d.invalid", stamp)
	task := func(name string, sources ...int64) int64 {
		t.Helper()
		created, err := d.CreateTaskWithOptions(name, "goal", TaskCreateOptions{SourceTaskIDs: sources})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM tasks WHERE id=$1`, created.ID) })
		return created.ID
	}
	owner := task("owner")
	other, follower := task("other"), task("follower", owner)
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM assets WHERE root_domain=$1 OR ip LIKE '198.51.100.%'`, root)
	})
	const ownerIP, otherIP, followerIP = "198.51.100.10", "198.51.100.20", "198.51.100.30"
	for id, ip := range map[int64]string{owner: ownerIP, other: otherIP} {
		if _, err := assets.AddOperatorScope(id, "ip", ip, "test scope"); err != nil {
			t.Fatal(err)
		}
	}
	login := func(name string) []map[string]any {
		return []map[string]any{{"type": "basic", "username": name, "password": "pw-of-" + name}}
	}
	service := func(req UpsertHTTPServiceReq) int64 {
		t.Helper()
		id, err := assets.UpsertHTTPService(req)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	address := func(id int64) string {
		t.Helper()
		var ip, segment string
		if err := d.QueryRow(`SELECT COALESCE(ip,''), COALESCE(c_segment::text,'') FROM assets WHERE id=$1`, id).Scan(&ip, &segment); err != nil {
			t.Fatal(err)
		}
		return ip + " " + segment
	}
	users := func(list []*Asset, err error) []string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 {
			t.Fatalf("want one asset, got %d", len(list))
		}
		js, _ := json.Marshal(list[0])
		if strings.Contains(string(js), "_task_id") {
			t.Errorf("the saving task is shown: %s", js)
		}
		names := []string{}
		for _, a := range list[0].Auth {
			names = append(names, a["username"].(string))
		}
		slices.Sort(names)
		return names
	}

	url := "https://app." + root + "/"
	id := service(UpsertHTTPServiceReq{URL: url, IP: ownerIP, Auth: login("owner"), TaskID: owner})
	route, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: url + "orders", Method: "GET", IP: ownerIP, TaskID: owner})
	if err != nil {
		t.Fatal(err)
	}
	ownerAddress := address(id)

	// The other task registers both, then its probe of the page comes in.
	if got := service(UpsertHTTPServiceReq{URL: url, IP: otherIP, Auth: login("other"), TaskID: other}); got != id {
		t.Fatalf("same URL made asset %d, want %d", got, id)
	}
	if _, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: url + "orders", Method: "GET", IP: otherIP, TaskID: other}); err != nil {
		t.Fatal(err)
	}
	status := 200
	service(UpsertHTTPServiceReq{URL: url, IP: otherIP, StatusCode: &status, TaskID: other, ObservationOnly: true})
	service(UpsertHTTPServiceReq{URL: url, IP: otherIP, TaskID: other})
	if a, b := address(id), address(route); a != ownerAddress || b != ownerAddress {
		t.Errorf("addresses after the other task = %q and %q, want %q", a, b, ownerAddress)
	}
	if got, err := assets.GetByIDsInScope(other, []int64{id, route}); err != nil || len(got) != 0 {
		t.Errorf("the IP scope of the other task holds %d of the owner's rows (%v)", len(got), err)
	}
	if got := users(assets.QueryByTask(other, "service", 0, 0)); !slices.Equal(got, []string{"other"}) {
		t.Errorf("auth shown to the other task = %v", got)
	}
	// Also when its own domain scope covers the URL.
	if _, err := assets.AddOperatorScope(other, "root_domain", root, "test scope"); err != nil {
		t.Fatal(err)
	}
	if got := users(assets.GetByIDsInScope(other, []int64{id})); !slices.Equal(got, []string{"other"}) {
		t.Errorf("auth shown to the other task in scope = %v", got)
	}
	if got := users(assets.GetByIDsInScope(owner, []int64{id})); !slices.Equal(got, []string{"owner"}) {
		t.Errorf("auth shown to the owner = %v", got)
	}
	if got := users(assets.GetByIDs([]int64{id})); !slices.Equal(got, []string{"other", "owner"}) {
		t.Errorf("auth in the shared library = %v", got)
	}

	// A task that has the owner as its source shares the row with it, both ways.
	service(UpsertHTTPServiceReq{URL: url, IP: followerIP, Auth: login("follower"), TaskID: follower})
	if got := address(id); !strings.HasPrefix(got, followerIP+" ") {
		t.Errorf("address after the follower = %q", got)
	}
	for _, reader := range []int64{owner, follower} {
		if got := users(assets.QueryByTask(reader, "service", 0, 0)); !slices.Equal(got, []string{"follower", "owner"}) {
			t.Errorf("auth shown to task %d = %v", reader, got)
		}
	}

	// An entry without a task is the owner's, and the operator can hand over all.
	if _, err := d.Exec(`UPDATE assets SET auth = auth || '{"username":"old"}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if got := users(assets.QueryByTask(other, "service", 0, 0)); !slices.Equal(got, []string{"other"}) {
		t.Errorf("auth shown to the other task with an older entry = %v", got)
	}
	if got := users(assets.QueryByTask(owner, "service", 0, 0)); !slices.Equal(got, []string{"follower", "old", "owner"}) {
		t.Errorf("auth shown to the owner with an older entry = %v", got)
	}
	if _, err := assets.AttachAssetsToTask(other, []int64{id}, "handed over"); err != nil {
		t.Fatal(err)
	}
	if got := users(assets.QueryByTask(other, "service", 0, 0)); !slices.Equal(got, []string{"follower", "old", "other", "owner"}) {
		t.Errorf("auth shown after the operator attached the asset = %v", got)
	}
}

// The address of a row is the owner's also when it has none yet, and a row that
// no task registered takes the address of the first one that does.
func TestUnknownAddressOfARegisteredURL(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	root := fmt.Sprintf("no-address-%d.invalid", time.Now().UnixNano())
	var tasks [2]int64
	for i := range tasks {
		task, err := d.CreateTask("address", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		tasks[i] = task.ID
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM tasks WHERE id=$1`, task.ID) })
	}
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM assets WHERE root_domain=$1 OR ip = '198.51.100.40'`, root)
	})
	for _, tc := range []struct {
		name  string
		first int64
		want  string
	}{{"owned", tasks[0], ""}, {"shared", 0, "198.51.100.40"}} {
		url := "https://" + tc.name + "." + root + "/"
		if _, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: url, TaskID: tc.first}); err != nil {
			t.Fatal(err)
		}
		id, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: url, IP: "198.51.100.40", TaskID: tasks[1]})
		if err != nil {
			t.Fatal(err)
		}
		var ip string
		if err := d.QueryRow(`SELECT COALESCE(ip,'') FROM assets WHERE id=$1`, id).Scan(&ip); err != nil || ip != tc.want {
			t.Errorf("%s: ip = %q (%v), want %q", tc.name, ip, err, tc.want)
		}
	}
}
