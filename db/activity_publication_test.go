package db

import (
	"io/fs"
	"testing"
	"time"
)

func publicationTestStore(t *testing.T) (*DB, *ExplorationStore) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("test", "publication")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	return d, d.Exploration(expID)
}

// Publication order is commit order: two transactions of one exploration cannot
// overlap between taking a cursor and committing.
func TestActivityPublicationFollowsCommits(t *testing.T) {
	d, es := publicationTestStore(t)
	insert := `INSERT INTO activity(exploration_id, kind) VALUES($1,'text') RETURNING id`
	first, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback()
	var firstID, secondID int64
	if err := first.QueryRow(insert, es.ID()).Scan(&firstID); err != nil {
		t.Fatal(err)
	}
	// Run the commit-time trigger now, as if the commit were slow.
	if _, err := first.Exec(`SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.QueryRow(insert, es.ID()).Scan(&secondID) }()
	select {
	case err := <-done:
		t.Fatalf("the second transaction overtook the first (%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	if items, err := es.ActivityPublished(nil, 0, 10); err != nil || len(items) != 0 {
		t.Fatalf("published before the commit: %+v (%v)", items, err)
	}
	if err := first.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	items, err := es.ActivityPublished(nil, 0, 10)
	if err != nil || len(items) != 2 || items[0].ID != firstID || items[1].ID != secondID || items[0].PubSeq >= items[1].PubSeq {
		t.Fatalf("published %+v (%v), want %d then %d", items, err, firstID, secondID)
	}
}

// Steps stored before the migration use their ID as cursor, and new ones come
// after all of them.
func TestActivityPublicationKeepsOldCursors(t *testing.T) {
	d, es := publicationTestStore(t)
	var old []int64
	for range 3 {
		id, err := es.AppendActivity(Activity{Kind: "text"})
		if err != nil {
			t.Fatal(err)
		}
		old = append(old, id)
	}
	if _, err := d.Exec(`UPDATE activity SET pub_seq=NULL WHERE exploration_id=$1`, es.ID()); err != nil {
		t.Fatal(err)
	}
	ddl, err := fs.ReadFile(migrationsFS(), "activity_publication_cursor.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(string(ddl)); err != nil {
		t.Fatal(err)
	}
	if cursor, err := es.ActivityCursor(); err != nil || cursor != old[2] {
		t.Fatalf("cursor = %d (%v), want the last ID %d", cursor, err, old[2])
	}
	id, err := es.AppendActivity(Activity{Kind: "text"})
	if err != nil {
		t.Fatal(err)
	}
	items, err := es.ActivityPublished(nil, old[1], 10)
	if err != nil || len(items) != 2 || items[0].ID != old[2] || items[1].ID != id {
		t.Fatalf("published %+v (%v), want %d then %d", items, err, old[2], id)
	}
}
