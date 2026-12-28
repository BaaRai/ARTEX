package chatgptauth

import (
	"context"
	"net/url"
	"testing"
)

func TestRegistryKeepsConnectionsIndependent(t *testing.T) {
	d := chatgptTestDB(t)
	r, err := NewRegistry(d, "http://127.0.0.1:8787/auth/callback", "")
	if err != nil {
		t.Fatal(err)
	}
	idA, idB := "test-team-a-"+t.Name(), "test-team-b-"+t.Name()
	t.Cleanup(func() { _ = d.DeleteChatGPTConnection(idA); _ = d.DeleteChatGPTConnection(idB) })

	linkA, err := r.Start(context.Background(), idA)
	if err != nil {
		t.Fatal(err)
	}
	linkB, err := r.Start(context.Background(), idB)
	if err != nil {
		t.Fatal(err)
	}
	if linkA == linkB {
		t.Fatal("two connections produced the same authorization URL")
	}
	for _, id := range []string{idA, idB} {
		if row, err := d.ChatGPTConnection(id); err != nil || row == nil {
			t.Fatalf("connection %s did not get its own row: %v", id, err)
		}
	}

	ma, err := r.Manager(idA)
	if err != nil {
		t.Fatal(err)
	}
	ma.data.AccessToken, ma.data.RefreshToken = "tok-a", "refresh-a"
	ma.data.Scopes = []string{requiredScope, "resource.invoke"}
	// Status() now reloads from the database first, so the mutation above must
	// be persisted rather than left in memory only.
	if err := d.SaveChatGPTConnection(&ma.data); err != nil {
		t.Fatal(err)
	}
	mb, err := r.Manager(idB)
	if err != nil {
		t.Fatal(err)
	}
	mb.data.AccessToken, mb.data.RefreshToken = "tok-b", "refresh-b"
	mb.data.Scopes = []string{requiredScope, "resource.invoke"}
	if err := d.SaveChatGPTConnection(&mb.data); err != nil {
		t.Fatal(err)
	}

	if !r.Status(idA).Connected || !r.Status(idB).Connected {
		t.Fatal("expected both connections to report connected")
	}
	if r.Status(idA).Connected != true {
		t.Fatal("status mixed up between connections")
	}

	// A callback only names the OAuth state, not which connection it belongs
	// to: Callback must find the right one by matching pending state.
	uA, _ := url.Parse(linkA)
	if err := r.Callback(context.Background(), url.Values{"state": {uA.Query().Get("state")}, "error": {"access_denied"}}); err == nil {
		t.Fatal("expected decline to surface as an error")
	}
	if ma.waiting != nil {
		t.Fatal("matched connection's pending request should be cleared")
	}
	if mb.waiting == nil {
		t.Fatal("other connection's pending request must be untouched")
	}
}

func TestRegistryRejectsBadConnectionID(t *testing.T) {
	d := chatgptTestDB(t)
	r, err := NewRegistry(d, "http://127.0.0.1:8787/auth/callback", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Manager("has a space"); err == nil {
		t.Fatal("expected invalid connection id to be rejected")
	}
}

func TestRegistryDefaultIDSharesLegacyRow(t *testing.T) {
	d := chatgptTestDB(t)
	t.Cleanup(func() { _ = d.DeleteChatGPTConnection("default") })
	r, err := NewRegistry(d, "http://127.0.0.1:8787/auth/callback", "")
	if err != nil {
		t.Fatal(err)
	}
	m, err := r.Manager("")
	if err != nil {
		t.Fatal(err)
	}
	if m.connID != "default" {
		t.Fatalf("empty id should resolve to the \"default\" connection, got %q", m.connID)
	}
	m2, err := r.Manager("default")
	if err != nil {
		t.Fatal(err)
	}
	if m2 != m {
		t.Fatal("\"\" and \"default\" should resolve to the same Manager instance")
	}
}
