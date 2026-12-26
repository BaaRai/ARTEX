package db

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// openScratch opens a new, empty database named after suffix (see scratchDSN)
// and returns its DSN with the open handle.
func openScratch(t *testing.T, suffix string) (string, *DB) {
	t.Helper()
	dsn := scratchDSN(t, suffix)
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return dsn, d
}

// rerunUsersMigration removes the 0029 marker and opens dsn again, so Open
// runs 0029_users.sql a second time over the existing tables.
func rerunUsersMigration(t *testing.T, d *DB, dsn string) *DB {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM schema_migrations WHERE version >= 29`); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d2, err := Open(dsn)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	t.Cleanup(func() { d2.Close() })
	return d2
}

func mustBreakGlass(t *testing.T, d *DB) *User {
	t.Helper()
	u, err := d.GetUserByUsername("ARTEX")
	if err != nil {
		t.Fatal(err)
	}
	if u == nil {
		t.Fatal("ARTEX user missing after migration")
	}
	if !u.IsBreakGlass || u.Source != UserSourceLocal || u.DisabledAt != nil {
		t.Fatalf("ARTEX user = %+v, want an enabled local break-glass account", u)
	}
	return u
}

func countUsers(t *testing.T, d *DB) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A fresh install has no password yet: the seed creates ARTEX without a hash,
// and running the migration again neither fails nor adds a second row.
func TestUsersMigrationFreshInstall(t *testing.T) {
	dsn, d := openScratch(t, "users_fresh")
	if u := mustBreakGlass(t, d); u.PasswordHash != "" {
		t.Fatalf("fresh install: password_hash = %q, want none", u.PasswordHash)
	}
	d = rerunUsersMigration(t, d, dsn)
	mustBreakGlass(t, d)
	if n := countUsers(t, d); n != 1 {
		t.Fatalf("users after second run = %d, want 1", n)
	}
}

// An upgrade seeds ARTEX without copying the password hash: login still reads
// the setting, which stays as it was. A rerun leaves an existing ARTEX row (in
// any letter case) unchanged.
func TestUsersMigrationUpgradeKeepsPasswordInSetting(t *testing.T) {
	dsn, d := openScratch(t, "users_upgrade")
	// Simulate a database from before 0029 that already has a password.
	if _, err := d.Exec(`DROP TABLE role_bindings, group_members, groups, user_sessions, user_identities, users`); err != nil {
		t.Fatal(err)
	}
	const hash = "$2a$10$abcdefghijklmnopqrstuuJ0123456789abcdefghijklmnopqrstu"
	if err := d.SetSetting("auth.password_hash", hash); err != nil {
		t.Fatal(err)
	}
	d = rerunUsersMigration(t, d, dsn)
	if u := mustBreakGlass(t, d); u.PasswordHash != "" {
		t.Fatalf("password_hash = %q, want none: the hash stays in the setting", u.PasswordHash)
	}
	if got, _, err := d.GetSetting("auth.password_hash"); err != nil || got != hash {
		t.Fatalf("setting after migration = %q, %v; want it unchanged", got, err)
	}

	// The seed is not re-applied over an existing row.
	if _, err := d.Exec(`UPDATE users SET username='artex', password_hash='kept'`); err != nil {
		t.Fatal(err)
	}
	d = rerunUsersMigration(t, d, dsn)
	if n := countUsers(t, d); n != 1 {
		t.Fatalf("users after rerun = %d, want 1", n)
	}
	u := mustBreakGlass(t, d)
	if u.Username != "artex" || u.PasswordHash != "kept" {
		t.Fatalf("rerun changed the existing user: %+v", u)
	}
}

// Every CHECK constraint on the 0029 tables has a name a later migration can
// use.
func TestUsersMigrationNamesChecks(t *testing.T) {
	_, d := openScratch(t, "users_checks")
	rows, err := d.Query(`SELECT conname FROM pg_constraint
WHERE contype='c' AND conrelid IN ('users'::regclass, 'user_identities'::regclass, 'user_sessions'::regclass)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	slices.Sort(names)
	want := []string{
		"user_identities_provider_nonblank", "user_identities_subject_nonblank",
		"user_sessions_client_ip_len", "user_sessions_id_nonblank", "user_sessions_user_agent_len",
		"users_break_glass_local", "users_password_local_only", "users_source_valid",
		"users_username_limits", "users_username_nonblank",
	}
	if !slices.Equal(names, want) {
		t.Errorf("CHECK constraints = %v, want %v", names, want)
	}
}

func TestUsersStore(t *testing.T) {
	_, d := openScratch(t, "users_store")

	email := "alice@example.com"
	alice, err := d.CreateUser(NewUser{Username: " Alice ", DisplayName: "Alice", Email: &email, PasswordHash: "h1"})
	if err != nil {
		t.Fatal(err)
	}
	if alice.Username != "Alice" || alice.Source != UserSourceLocal || alice.IsBreakGlass || alice.PasswordHash != "h1" {
		t.Fatalf("created user = %+v", alice)
	}

	t.Run("username is unique case-insensitively", func(t *testing.T) {
		for _, name := range []string{"alice", "ALICE", "artex"} {
			if _, err := d.CreateUser(NewUser{Username: name}); !errors.Is(err, ErrUsernameTaken) {
				t.Errorf("CreateUser(%q) err = %v, want ErrUsernameTaken", name, err)
			}
		}
		if _, err := d.CreateUser(NewUser{Username: "  "}); !errors.Is(err, ErrUserInvalid) {
			t.Errorf("blank username err = %v, want ErrUserInvalid", err)
		}
		got, err := d.GetUserByUsername("aLiCe")
		if err != nil || got == nil || got.ID != alice.ID {
			t.Fatalf("GetUserByUsername(aLiCe) = %+v, %v", got, err)
		}
		if got, err := d.GetUserByUsername("nobody"); got != nil || err != nil {
			t.Fatalf("GetUserByUsername(nobody) = %+v, %v; want nil, nil", got, err)
		}
	})

	t.Run("SSO user has no password and cannot be break-glass", func(t *testing.T) {
		u, err := d.CreateUser(NewUser{Username: "sso-user", Source: UserSourceOIDC})
		if err != nil {
			t.Fatal(err)
		}
		if u.PasswordHash != "" || u.Source != UserSourceOIDC {
			t.Fatalf("sso user = %+v", u)
		}
		if _, err := d.Exec(`UPDATE users SET is_break_glass=TRUE WHERE id=$1`, u.ID); err == nil {
			t.Fatal("a non-local user was marked break-glass")
		}
		if _, err := d.CreateUser(NewUser{Username: "bad-source", Source: "kerberos"}); err == nil {
			t.Fatal("unknown source accepted")
		}
	})

	t.Run("only a local user has a password", func(t *testing.T) {
		if _, err := d.CreateUser(NewUser{Username: "sso-pw", Source: UserSourceSAML, PasswordHash: "h"}); !errors.Is(err, ErrUserInvalid) {
			t.Errorf("CreateUser(SSO with password) err = %v, want ErrUserInvalid", err)
		}
		u, err := d.GetUserByUsername("sso-user")
		if err != nil || u == nil {
			t.Fatalf("sso-user: %v, %v", u, err)
		}
		if ok, err := d.SetUserPassword(u.ID, "h"); ok || !errors.Is(err, ErrUserInvalid) {
			t.Errorf("SetUserPassword(SSO) = %v, %v; want ErrUserInvalid", ok, err)
		}
		if ok, err := d.SetUserPassword(u.ID, ""); !ok || err != nil {
			t.Errorf("clearing an SSO user's password = %v, %v", ok, err)
		}
		// The constraint holds without the Go check too.
		if _, err := d.Exec(`UPDATE users SET password_hash='h' WHERE id=$1`, u.ID); !userCheckViolation(err, "users_password_local_only") {
			t.Errorf("raw password on an SSO user err = %v, want users_password_local_only", err)
		}
	})

	t.Run("username limits", func(t *testing.T) {
		for _, name := range []string{strings.Repeat("a", UsernameMaxChars+1), "tab\tuser", "nul\x00user", "del\x7fuser", "c1\u0085user"} {
			if _, err := d.CreateUser(NewUser{Username: name}); !errors.Is(err, ErrUserInvalid) {
				t.Errorf("CreateUser(%q) err = %v, want ErrUserInvalid", name, err)
			}
		}
		// 128 characters, more than 128 bytes.
		long := strings.Repeat("é", UsernameMaxChars)
		if _, err := d.CreateUser(NewUser{Username: long}); err != nil {
			t.Errorf("CreateUser(128 characters) err = %v", err)
		}
		for _, name := range []string{strings.Repeat("b", UsernameMaxChars+1), "tab\tuser"} {
			if _, err := d.Exec(`INSERT INTO users (username) VALUES ($1)`, name); !userCheckViolation(err, "users_username_limits") {
				t.Errorf("raw insert of %q err = %v, want users_username_limits", name, err)
			}
		}
	})

	t.Run("password", func(t *testing.T) {
		if ok, err := d.SetUserPassword(alice.ID, "h2"); !ok || err != nil {
			t.Fatalf("SetUserPassword = %v, %v", ok, err)
		}
		if u, _ := d.GetUserByID(alice.ID); u.PasswordHash != "h2" {
			t.Fatalf("password_hash = %q, want h2", u.PasswordHash)
		}
		if ok, err := d.SetUserPassword(-1, "h"); ok || err != nil {
			t.Fatalf("SetUserPassword(missing) = %v, %v", ok, err)
		}
	})

	t.Run("identity is linked to one user only", func(t *testing.T) {
		bob, err := d.CreateUser(NewUser{Username: "bob"})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.LinkIdentity(alice.ID, "okta", "00u1"); err != nil {
			t.Fatal(err)
		}
		for _, uid := range []int64{alice.ID, bob.ID} {
			if err := d.LinkIdentity(uid, "okta", "00u1"); !errors.Is(err, ErrIdentityLinked) {
				t.Errorf("relink to user %d err = %v, want ErrIdentityLinked", uid, err)
			}
		}
		// The same subject at another provider is another identity.
		if err := d.LinkIdentity(bob.ID, "entra", "00u1"); err != nil {
			t.Fatal(err)
		}
		if u, err := d.GetUserByIdentity("okta", "00u1"); err != nil || u == nil || u.ID != alice.ID {
			t.Fatalf("GetUserByIdentity(okta) = %+v, %v", u, err)
		}
		if u, err := d.GetUserByIdentity("entra", "00u1"); err != nil || u == nil || u.ID != bob.ID {
			t.Fatalf("GetUserByIdentity(entra) = %+v, %v", u, err)
		}
		// Subjects are opaque: no case folding.
		if u, err := d.GetUserByIdentity("okta", "00U1"); u != nil || err != nil {
			t.Fatalf("GetUserByIdentity(okta, 00U1) = %+v, %v; want nil, nil", u, err)
		}
	})

	t.Run("sessions", func(t *testing.T) {
		now := time.Now()
		s, err := d.CreateSession("jti-1", alice.ID, now.Add(time.Hour), "ua", "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		if !s.Active(now) || s.UserAgent != "ua" || s.ClientIP != "192.0.2.1" {
			t.Fatalf("new session = %+v", s)
		}
		if _, err := d.CreateSession("", alice.ID, now.Add(time.Hour), "", ""); !errors.Is(err, ErrSessionIDNeeded) {
			t.Fatalf("empty id err = %v", err)
		}
		if ok, err := d.TouchSession("jti-1"); !ok || err != nil {
			t.Fatalf("TouchSession = %v, %v", ok, err)
		}
		if ok, _ := d.RevokeSession("jti-1"); !ok {
			t.Fatal("RevokeSession: not revoked")
		}
		if ok, _ := d.RevokeSession("jti-1"); ok {
			t.Fatal("second RevokeSession reported a change")
		}
		if ok, _ := d.TouchSession("jti-1"); ok {
			t.Fatal("TouchSession accepted a revoked session")
		}
		got, err := d.GetSession("jti-1")
		if err != nil || got == nil || got.Active(time.Now()) {
			t.Fatalf("revoked session = %+v, %v; want inactive", got, err)
		}

		// Expired: stored but inactive, cannot be touched, and deleted by the sweep.
		if _, err := d.CreateSession("jti-old", alice.ID, now.Add(-time.Minute), "", ""); err != nil {
			t.Fatal(err)
		}
		if ok, _ := d.TouchSession("jti-old"); ok {
			t.Fatal("TouchSession accepted an expired session")
		}
		n, err := d.DeleteExpiredSessions()
		if err != nil || n != 1 {
			t.Fatalf("DeleteExpiredSessions = %d, %v; want 1", n, err)
		}
		if got, _ := d.GetSession("jti-old"); got != nil {
			t.Fatal("expired session not deleted")
		}
		if got, _ := d.GetSession("jti-1"); got == nil {
			t.Fatal("revoked but unexpired session was deleted")
		}

		// RevokeUserSessions revokes only the open sessions of that user.
		for _, id := range []string{"jti-2", "jti-3"} {
			if _, err := d.CreateSession(id, alice.ID, now.Add(time.Hour), "", ""); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := d.RevokeUserSessions(alice.ID); err != nil || n != 2 {
			t.Fatalf("RevokeUserSessions = %d, %v; want 2", n, err)
		}
	})

	t.Run("disable revokes sessions", func(t *testing.T) {
		carol, err := d.CreateUser(NewUser{Username: "carol"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.CreateSession("carol-1", carol.ID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
		if ok, err := d.DisableUser(carol.ID); !ok || err != nil {
			t.Fatalf("DisableUser = %v, %v", ok, err)
		}
		u, _ := d.GetUserByID(carol.ID)
		if u.DisabledAt == nil {
			t.Fatal("disabled_at not set")
		}
		if s, _ := d.GetSession("carol-1"); s == nil || s.RevokedAt == nil {
			t.Fatalf("session after disable = %+v, want revoked", s)
		}
		if ok, err := d.DisableUser(-1); ok || err != nil {
			t.Fatalf("DisableUser(missing) = %v, %v", ok, err)
		}
	})

	t.Run("a disabled user gets and keeps no session", func(t *testing.T) {
		erin, err := d.CreateUser(NewUser{Username: "erin"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.CreateSession("erin-1", erin.ID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
		// Disabled outside DisableUser, so the session is not revoked.
		if _, err := d.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, erin.ID); err != nil {
			t.Fatal(err)
		}
		s, err := d.GetSession("erin-1")
		if err != nil || s == nil || s.RevokedAt != nil || !s.UserDisabled || s.Active(time.Now()) {
			t.Fatalf("session of a disabled user = %+v, %v; want unrevoked but inactive", s, err)
		}
		if ok, err := d.TouchSession("erin-1"); ok || err != nil {
			t.Errorf("TouchSession for a disabled user = %v, %v; want false", ok, err)
		}
		if _, err := d.CreateSession("erin-2", erin.ID, time.Now().Add(time.Hour), "", ""); !errors.Is(err, ErrUserDisabled) {
			t.Errorf("CreateSession for a disabled user err = %v, want ErrUserDisabled", err)
		}
		if _, err := d.CreateSession("nobody-1", -1, time.Now().Add(time.Hour), "", ""); !errors.Is(err, ErrUserDisabled) {
			t.Errorf("CreateSession for a missing user err = %v, want ErrUserDisabled", err)
		}
	})

	t.Run("session user agent and client address are cut", func(t *testing.T) {
		ua := strings.Repeat("x", SessionUserAgentMax-1) + "é" // the cut falls inside é
		s, err := d.CreateSession("long-ua", alice.ID, time.Now().Add(time.Hour), ua, strings.Repeat("1", 100))
		if err != nil {
			t.Fatal(err)
		}
		if len(s.UserAgent) != SessionUserAgentMax-1 || len(s.ClientIP) != SessionClientIPMax {
			t.Errorf("stored user agent %d bytes, client IP %d bytes", len(s.UserAgent), len(s.ClientIP))
		}
		got, err := d.GetSession("long-ua")
		if err != nil || got == nil || got.UserAgent != s.UserAgent || got.ClientIP != s.ClientIP {
			t.Errorf("GetSession = %+v, %v; want the cut values", got, err)
		}
	})

	t.Run("the last enabled break-glass user cannot be disabled", func(t *testing.T) {
		artex := mustBreakGlass(t, d)
		if ok, err := d.DisableUser(artex.ID); ok || !errors.Is(err, ErrLastBreakGlass) {
			t.Fatalf("DisableUser(last break-glass) = %v, %v; want ErrLastBreakGlass", ok, err)
		}
		mustBreakGlass(t, d)
		// With a second enabled break-glass user, one of them can go.
		second, err := d.CreateUser(NewUser{Username: "second-break-glass"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE users SET is_break_glass=TRUE WHERE id=$1`, second.ID); err != nil {
			t.Fatal(err)
		}
		if ok, err := d.DisableUser(second.ID); !ok || err != nil {
			t.Fatalf("DisableUser(one of two break-glass) = %v, %v", ok, err)
		}
		if ok, err := d.DisableUser(artex.ID); ok || !errors.Is(err, ErrLastBreakGlass) {
			t.Fatalf("DisableUser(now the last break-glass) = %v, %v; want ErrLastBreakGlass", ok, err)
		}
	})

	t.Run("deleting a user deletes its identities and sessions", func(t *testing.T) {
		dave, err := d.CreateUser(NewUser{Username: "dave"})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.LinkIdentity(dave.ID, "ldap", "guid-dave"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.CreateSession("dave-1", dave.ID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`DELETE FROM users WHERE id=$1`, dave.ID); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := d.QueryRow(`SELECT (SELECT count(*) FROM user_identities WHERE user_id=$1) + (SELECT count(*) FROM user_sessions WHERE user_id=$1)`, dave.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%d identity/session rows left after deleting the user", n)
		}
	})
}

// rolesOf returns the roles of the user name (UserRoles of its id) and fails
// the test on an error.
func rolesOf(t *testing.T, d *DB, name string) []string {
	t.Helper()
	u, err := d.GetUserByUsername(name)
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	if u != nil {
		id = u.ID
	}
	roles, err := d.UserRoles(id)
	if err != nil {
		t.Fatal(err)
	}
	return roles
}

// An upgrade gives every user that exists before role_bindings.sql a global admin binding,
// so every user keeps the access it had. A rerun adds no second binding.
func TestRoleBindingsMigrationGivesExistingUsersAdmin(t *testing.T) {
	dsn, d := openScratch(t, "roles_upgrade")
	// Simulate a database from before role_bindings.sql with users besides ARTEX.
	if _, err := d.Exec(`DROP TABLE role_bindings, group_members, groups`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO users (username, disabled_at) VALUES ('alice', NULL), ('bob', now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM schema_migrations WHERE name = 'role_bindings.sql'`); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	for _, name := range []string{"ARTEX", "alice"} {
		if got := rolesOf(t, d, name); !slices.Equal(got, []string{"admin"}) {
			t.Errorf("%s after the upgrade: roles %v, want [admin]", name, got)
		}
	}
	countAdmin := func() (n int) {
		t.Helper()
		if err := d.QueryRow(`SELECT count(*) FROM role_bindings WHERE role='admin' AND company_id IS NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := countAdmin(); n != 3 { // ARTEX and the disabled bob too
		t.Fatalf("admin bindings = %d, want 3", n)
	}
	d = rerunUsersMigration(t, d, dsn)
	if n := countAdmin(); n != 3 {
		t.Errorf("admin bindings after a rerun = %d, want 3", n)
	}
}

// A user's roles are the union of its own global bindings and those of its
// groups. Another user's or group's binding, a binding for one company and
// the bindings of a disabled user do not count. CreateUser binds only the
// roles it is given. A break-glass user is admin without a binding.
func TestUserRoles(t *testing.T) {
	_, d := openScratch(t, "roles_union")
	carol, err := d.CreateUser(NewUser{Username: "Carol"})
	if err != nil {
		t.Fatal(err)
	}
	dave, err := d.CreateUser(NewUser{Username: "dave"})
	if err != nil {
		t.Fatal(err)
	}
	if got := rolesOf(t, d, "carol"); len(got) != 0 {
		t.Fatalf("new user without roles: roles %v, want none", got)
	}
	if _, err := d.CreateUser(NewUser{Username: "erin", Roles: []string{"viewer", "approver", "viewer"}}); err != nil {
		t.Fatal(err)
	}
	if got := rolesOf(t, d, "erin"); !slices.Equal(got, []string{"approver", "viewer"}) {
		t.Errorf("new user with roles, one given twice: roles %v, want [approver viewer]", got)
	}
	if _, err := d.CreateUser(NewUser{Username: "frank", Roles: []string{"viewer", "root"}}); !errors.Is(err, ErrUserInvalid) {
		t.Errorf("CreateUser with an unknown role: err %v, want ErrUserInvalid", err)
	}
	if u, err := d.GetUserByUsername("frank"); u != nil || err != nil {
		t.Errorf("the user with an unknown role was created: %+v, %v", u, err)
	}
	if _, err := d.Exec(`DELETE FROM role_bindings WHERE user_id=(SELECT id FROM users WHERE username='ARTEX')`); err != nil {
		t.Fatal(err)
	}
	if got := rolesOf(t, d, "ARTEX"); !slices.Equal(got, []string{"admin"}) {
		t.Errorf("break-glass user without bindings: roles %v, want [admin]", got)
	}
	if _, err := d.Exec(`UPDATE users SET disabled_at=now() WHERE username='ARTEX'`); err != nil {
		t.Fatal(err)
	}
	if got := rolesOf(t, d, "ARTEX"); len(got) != 0 {
		t.Errorf("disabled break-glass user: roles %v, want none", got)
	}
	var mine, theirs, company int64
	for _, q := range []struct {
		sql string
		id  *int64
	}{
		{`INSERT INTO groups (name) VALUES ('approvers') RETURNING id`, &mine},
		{`INSERT INTO groups (name) VALUES ('operators') RETURNING id`, &theirs},
		{`INSERT INTO companies (name, nkey) VALUES ('Co', 'co') RETURNING id`, &company},
	} {
		if err := d.QueryRow(q.sql).Scan(q.id); err != nil {
			t.Fatal(err)
		}
	}
	// carol: viewer of her own and through her group, approver through it;
	// dave: admin, operator through the other group; company-only bindings.
	must := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	must(`INSERT INTO role_bindings (user_id, role) VALUES ($1, 'viewer'), ($2, 'admin')`, carol.ID, dave.ID)
	must(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2), ($3, $4)`, mine, carol.ID, theirs, dave.ID)
	must(`INSERT INTO role_bindings (group_id, role) VALUES ($1, 'approver'), ($1, 'viewer'), ($2, 'operator')`, mine, theirs)
	must(`INSERT INTO role_bindings (user_id, role, company_id) VALUES ($1, 'admin', $2)`, carol.ID, company)
	must(`INSERT INTO role_bindings (group_id, role, company_id) VALUES ($1, 'operator', $2)`, mine, company)
	if got := rolesOf(t, d, "CAROL"); !slices.Equal(got, []string{"approver", "viewer"}) {
		t.Errorf("own and group bindings: roles %v, want [approver viewer]", got)
	}
	if got := rolesOf(t, d, "nobody"); len(got) != 0 {
		t.Errorf("missing user: roles %v, want none", got)
	}
	must(`DELETE FROM group_members WHERE user_id=$1`, carol.ID)
	if got := rolesOf(t, d, "carol"); !slices.Equal(got, []string{"viewer"}) {
		t.Errorf("after leaving the group: roles %v, want [viewer]", got)
	}
	must(`UPDATE users SET disabled_at=now() WHERE id=$1`, carol.ID)
	if got := rolesOf(t, d, "carol"); len(got) != 0 {
		t.Errorf("disabled user: roles %v, want none", got)
	}

	// Constraints: one subject, a known role, one binding per subject, role
	// and scope (carol has viewer), group names unique in any letter case;
	// deleting a user or group deletes its bindings.
	for _, q := range []string{
		`INSERT INTO role_bindings (role) VALUES ('viewer')`,
		`INSERT INTO role_bindings (user_id, group_id, role) VALUES ($1, $2, 'viewer')`,
		`INSERT INTO role_bindings (user_id, role) VALUES ($1, 'root')`,
		`INSERT INTO role_bindings (user_id, role) VALUES ($1, 'viewer')`,
		`INSERT INTO groups (name) VALUES ('APPROVERS')`,
	} {
		args := []any{carol.ID, mine}[:strings.Count(q, "$")]
		if _, err := d.Exec(q, args...); err == nil {
			t.Errorf("accepted: %s", q)
		}
	}
	must(`DELETE FROM users WHERE id=$1`, dave.ID)
	must(`DELETE FROM groups WHERE id=$1`, mine)
	var left int
	if err := d.QueryRow(`SELECT count(*) FROM role_bindings WHERE user_id=$1 OR group_id=$2`, dave.ID, mine).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("%d bindings left after deleting their user and group", left)
	}
}
