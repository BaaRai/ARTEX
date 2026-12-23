package db

import (
	"encoding/json"
	"strings"
	"testing"
)

const restoreDefaultPortHost = "restore-defaultport.example"

func restoreDefaultPortCleanup(d *DB) {
	d.Exec(`DELETE FROM assets WHERE url LIKE '%` + restoreDefaultPortHost + `%' OR root_domain = '` + restoreDefaultPortHost + `'`) //nolint:errcheck
}

// A live row written before normalizeURL dropped default ports still holds
// http://h:80/x. Restoring an archive of that row must reuse it, not insert a
// second, portless row beside it.
func TestRestoreArchiveAssetsReusesLegacyDefaultPortRow(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()
	restoreDefaultPortCleanup(d)
	defer restoreDefaultPortCleanup(d)
	const liveTaskID, archivedTaskID = int64(880000011), int64(880000012)

	legacyURL := "http://" + restoreDefaultPortHost + ":80/x"
	svcID, err := av2.UpsertHTTPService(UpsertHTTPServiceReq{URL: legacyURL, TaskID: liveTaskID})
	if err != nil {
		t.Fatal(err)
	}
	epID, err := av2.UpsertEndpoint(UpsertEndpointReq{URL: legacyURL, Method: "GET", TaskID: liveTaskID})
	if err != nil {
		t.Fatal(err)
	}
	// Put the rows back to the spelling the old normalizeURL stored.
	if _, err := d.Exec(`UPDATE assets SET url=$1 WHERE id = ANY($2::bigint[])`, legacyURL, bigintArray(svcID, epID)); err != nil {
		t.Fatal(err)
	}
	rows := archivedAssetRows(t, d, svcID, epID)
	rows[0]["id"], rows[1]["id"] = int64(990000301), int64(990000302)
	for _, row := range rows {
		row["task_ids"] = []any{archivedTaskID}
	}

	mapping := restoreArchivedAssets(t, d, archivedTaskID, rows)
	for oldID, legacyID := range map[int64]int64{990000301: svcID, 990000302: epID} {
		if mapping[oldID] != legacyID {
			t.Fatalf("archived asset %d mapped to %d, want legacy row %d", oldID, mapping[oldID], legacyID)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url LIKE '%' || $1::text || '%'`, restoreDefaultPortHost).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("assets for %s = %d, want the 2 legacy rows only", restoreDefaultPortHost, n)
	}
	var taskIDs string
	if err := d.QueryRow(`SELECT task_ids::text FROM assets WHERE id=$1`, svcID).Scan(&taskIDs); err != nil {
		t.Fatal(err)
	}
	if want := bigintArray(liveTaskID, archivedTaskID); taskIDs != want {
		t.Fatalf("legacy service task_ids=%s, want %s", taskIDs, want)
	}
}

// One archived node can anchor both https://h:443 and https://h. Both now
// restore onto one asset, and the remapped anchors and task links must not
// repeat a primary key.
func TestRemapArchiveAssetReferencesDropsCollapsedDuplicates(t *testing.T) {
	tables := map[string]json.RawMessage{
		"exploration_anchors": json.RawMessage(`[{"node_id":7,"asset_id":101},{"node_id":7,"asset_id":102},{"node_id":8,"asset_id":102}]`),
		"task_asset_links":    json.RawMessage(`[{"task_id":3,"asset_id":101,"source":"system"},{"task_id":3,"asset_id":102,"source":"agent"}]`),
		"findings":            json.RawMessage(`[{"id":1,"asset_ids":[101,102,9]}]`),
		"exploration_nodes":   json.RawMessage(`[{"id":7,"payload":{"asset_ids":[102,101]}}]`),
	}
	out, err := remapArchiveAssetReferences(tables, map[int64]int64{101: 500, 102: 500})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out["exploration_anchors"]), `[{"asset_id":500,"node_id":7},{"asset_id":500,"node_id":8}]`; got != want {
		t.Fatalf("anchors=%s, want %s", got, want)
	}
	// The agent link's provenance wins over the generic system link,
	// whatever their archive order.
	if got, want := string(out["task_asset_links"]), `[{"asset_id":500,"source":"agent","task_id":3}]`; got != want {
		t.Fatalf("task links=%s, want %s", got, want)
	}
	if got, want := string(out["findings"]), `[{"asset_ids":[500,9],"id":1}]`; got != want {
		t.Fatalf("findings=%s, want %s", got, want)
	}
	if got, want := string(out["exploration_nodes"]), `[{"id":7,"payload":{"asset_ids":[500]}}]`; got != want {
		t.Fatalf("exploration nodes=%s, want %s", got, want)
	}

	// Same links in the other archive order: the agent link is kept.
	reversed, err := remapArchiveAssetReferences(map[string]json.RawMessage{
		"task_asset_links": json.RawMessage(`[{"task_id":3,"asset_id":102,"source":"agent"},{"task_id":3,"asset_id":101,"source":"system"}]`),
	}, map[int64]int64{101: 500, 102: 500})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(reversed["task_asset_links"]), `[{"asset_id":500,"source":"agent","task_id":3}]`; got != want {
		t.Fatalf("task links (agent first)=%s, want %s", got, want)
	}
}

// A legacy live row whose URL still carries credentials must not be reused by
// the archived-spelling lookup; restore lands on a credential-free row.
func TestRestoreArchiveAssetsSkipsLegacyRowWithUserinfo(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()
	restoreDefaultPortCleanup(d)
	defer restoreDefaultPortCleanup(d)
	const liveTaskID, archivedTaskID = int64(880000013), int64(880000014)

	credURL := "http://user:secret@" + restoreDefaultPortHost + ":80/cred"
	svcID, err := av2.UpsertHTTPService(UpsertHTTPServiceReq{URL: credURL, TaskID: liveTaskID})
	if err != nil {
		t.Fatal(err)
	}
	// An install older than the userinfo strip stored the raw spelling.
	if _, err := d.Exec(`UPDATE assets SET url=$1 WHERE id=$2`, credURL, svcID); err != nil {
		t.Fatal(err)
	}
	rows := archivedAssetRows(t, d, svcID)
	rows[0]["id"] = int64(990000303)
	rows[0]["task_ids"] = []any{archivedTaskID}

	mapping := restoreArchivedAssets(t, d, archivedTaskID, rows)
	if mapping[990000303] == svcID {
		t.Fatalf("archived asset reused credential-bearing legacy row %d", svcID)
	}
	var restoredURL string
	if err := d.QueryRow(`SELECT url FROM assets WHERE id=$1`, mapping[990000303]).Scan(&restoredURL); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(restoredURL, "secret") {
		t.Fatalf("restored asset url=%q carries credentials", restoredURL)
	}
}
