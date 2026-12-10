// Package perm lists the permissions an API route can require.
//
// Every route is registered with one of them (Server.handle). Public routes
// answer without a session, Authenticated routes need a valid session (any
// role, e.g. self-service password change and logout), ReadOnly routes are
// GET-only endpoints accessible to admin and readonly roles, and Admin routes
// require an admin session.
package perm

// Perm is the permission a route needs. The zero value means "not set", and
// a route without a permission is denied.
type Perm uint8

const (
	// Public routes are served without a session (sign-in, health, ready).
	Public Perm = iota + 1
	// Authenticated routes need a valid session (any role).
	Authenticated
	// ReadOnly routes are GET-only endpoints accessible to admin or readonly users.
	ReadOnly
	// Admin routes need a valid session belonging to an admin user.
	Admin
)

func (p Perm) String() string {
	switch p {
	case Public:
		return "public"
	case Authenticated:
		return "authenticated"
	case ReadOnly:
		return "readonly"
	case Admin:
		return "admin"
	}
	return "none"
}
