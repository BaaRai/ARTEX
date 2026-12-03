package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// InsertSettingIfAbsent is the fallback guarantee for auth.password_hash: the caller's
// GetSetting check may be defeated by a database error, or preempted by a concurrent
// request (bcrypt takes tens of milliseconds), so the "settable only once" guarantee must
// rest on the primary-key constraint, not on an upper-layer if.
func TestInsertSettingIfAbsentDoesNotOverwrite(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	// Use a test-only key; never touch the real auth.password_hash in the dev database.
	key := fmt.Sprintf("test.insert_if_absent.%d", time.Now().UnixNano())
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key) }()

	inserted, err := d.InsertSettingIfAbsent(key, "first")
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("first write should return inserted=true")
	}

	inserted, err = d.InsertSettingIfAbsent(key, "second")
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("an existing key should return inserted=false")
	}

	got, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		t.Fatalf("GetSetting: ok=%v err=%v", ok, err)
	}
	if got != "first" {
		t.Fatalf("value was overwritten to %q, should stay %q", got, "first")
	}
}

// A version row that cannot increment must roll the hash write back with it.
func TestRotatePasswordRollsBackHashWhenVersionCannotIncrement(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	hashKey := fmt.Sprintf("test.rotate_hash.%d", stamp)
	versionKey := fmt.Sprintf("test.rotate_version.%d", stamp)
	freshKey := fmt.Sprintf("test.rotate_fresh.%d", stamp)
	defer func() {
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2 OR key=$3`, hashKey, versionKey, freshKey)
	}()
	if err := d.SetSetting(hashKey, "old-hash"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(versionKey, "not-a-number"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RotatePassword(hashKey, "new-hash", versionKey, ""); err == nil {
		t.Fatal("increment of a non-numeric version should fail")
	}
	got, ok, err := d.GetSetting(hashKey)
	if err != nil || !ok || got != "old-hash" {
		t.Fatalf("hash=%q ok=%v err=%v, want the previous hash", got, ok, err)
	}
	ver, _, err := d.GetSetting(versionKey)
	if err != nil || ver != "not-a-number" {
		t.Fatalf("version=%q err=%v, want the previous value", ver, err)
	}

	n, err := d.RotatePassword(hashKey, "new-hash", freshKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("first version=%d want 1", n)
	}
	n, err = d.RotatePassword(hashKey, "newer-hash", freshKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("second version=%d want 2", n)
	}
}

// RotatePassword and InsertPassword revoke the named user's sessions (any
// letter case) in their transaction, and no one else's.
func TestPasswordWritesRevokeUserSessions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	name := fmt.Sprintf("Rotate-User-%d", stamp)
	u, err := d.CreateUser(NewUser{Username: name})
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateUser(NewUser{Username: name + "-other"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM users WHERE id=$1 OR id=$2`, u.ID, other.ID) }()
	hashKey := fmt.Sprintf("test.revoke_hash.%d", stamp)
	versionKey := fmt.Sprintf("test.revoke_version.%d", stamp)
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, hashKey, versionKey) }()

	newSession := func(userID int64, id string) {
		t.Helper()
		if _, err := d.CreateSession(id, userID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	revoked := func(id string) bool {
		t.Helper()
		s, err := d.GetSession(id)
		if err != nil || s == nil {
			t.Fatalf("session %s: %v, %v", id, s, err)
		}
		return s.RevokedAt != nil
	}

	newSession(u.ID, fmt.Sprintf("init-mine-%d", stamp))
	newSession(other.ID, fmt.Sprintf("init-other-%d", stamp))
	if _, inserted, err := d.InsertPassword(hashKey, "h1", versionKey, strings.ToLower(name)); err != nil || !inserted {
		t.Fatalf("InsertPassword: inserted=%v err=%v", inserted, err)
	}
	if !revoked(fmt.Sprintf("init-mine-%d", stamp)) || revoked(fmt.Sprintf("init-other-%d", stamp)) {
		t.Error("InsertPassword did not revoke exactly the user's sessions")
	}

	newSession(u.ID, fmt.Sprintf("rot-mine-%d", stamp))
	newSession(other.ID, fmt.Sprintf("rot-other-%d", stamp))
	if _, err := d.RotatePassword(hashKey, "h2", versionKey, name); err != nil {
		t.Fatal(err)
	}
	if !revoked(fmt.Sprintf("rot-mine-%d", stamp)) || revoked(fmt.Sprintf("rot-other-%d", stamp)) {
		t.Error("RotatePassword did not revoke exactly the user's sessions")
	}
}

// InsertPassword never moves the version back: after the hash is removed
// (to run the first-time setup again), the next insert continues from the
// stored version.
func TestInsertPasswordKeepsVersionIncreasing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	hashKey := fmt.Sprintf("test.reinit_hash.%d", stamp)
	versionKey := fmt.Sprintf("test.reinit_version.%d", stamp)
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, hashKey, versionKey) }()

	if v, inserted, err := d.InsertPassword(hashKey, "h1", versionKey, ""); err != nil || !inserted || v != 1 {
		t.Fatalf("first InsertPassword = %d, %v, %v; want 1", v, inserted, err)
	}
	if v, err := d.RotatePassword(hashKey, "h2", versionKey, ""); err != nil || v != 2 {
		t.Fatalf("RotatePassword = %d, %v; want 2", v, err)
	}
	if _, inserted, err := d.InsertPassword(hashKey, "h3", versionKey, ""); err != nil || inserted {
		t.Fatalf("InsertPassword over a hash: inserted=%v err=%v; want false", inserted, err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, hashKey); err != nil {
		t.Fatal(err)
	}
	if v, inserted, err := d.InsertPassword(hashKey, "h4", versionKey, ""); err != nil || !inserted || v != 3 {
		t.Fatalf("InsertPassword after the hash was removed = %d, %v, %v; want 3", v, inserted, err)
	}
}
