// Package perm lists the permissions an API route can require and the roles
// that grant them (#790).
//
// Every route is registered with one permission (Server.handle). Public
// routes answer without a session and Authenticated routes need a valid
// session only. View, Operate, Approve and Admin also need a role that grants
// them: a user's roles are the union of the roles bound to the user and to
// the groups the user belongs to (role_bindings, global bindings only); the
// break-glass account is always admin.
package perm

import "strings"

// Perm is the permission a route needs. The zero value means "not set", and
// a route without a permission is denied.
type Perm uint8

const (
	// Public routes are served without a session (sign-in, health, ready).
	Public Perm = iota + 1
	// Authenticated routes need a valid session and no role: the caller's own
	// account (GET /api/me) and nothing else.
	Authenticated
	// View reads tasks, findings, assets, traffic, LLM records and the
	// settings pages. Configuration secrets (keys, tokens, stored passwords,
	// MCP env) are masked; captured traffic, LLM records, command output and
	// MCP server arguments and URLs and custom tool URLs are not, and can hold credentials.
	View
	// Operate runs and steers tasks, chats, replays traffic, uses the shared
	// browser and edits task data.
	Operate
	// Approve decides what a task may reach: intercepts, target pins, task
	// and company scope. A field of an operate request with the same effect
	// (turbo on, target_gate off, intercept_rules, company_ids) needs Approve
	// too, checked by the handler that takes it; CHANGELOG.md says which
	// handlers do (#790).
	Approve
	// Admin changes what can run code or loosens a gate for every task:
	// tools, MCP servers, hooks, skills, agents, LLM keys and profiles,
	// settings, global allow rules and exemptions.
	Admin
)

func (p Perm) String() string {
	switch p {
	case Public:
		return "public"
	case Authenticated:
		return "authenticated"
	case View:
		return "view"
	case Operate:
		return "operate"
	case Approve:
		return "approve"
	case Admin:
		return "admin"
	}
	return "none"
}

// Roles is a set of roles, one bit per role.
type Roles uint8

const (
	Viewer Roles = 1 << iota
	Operator
	Approver
	AdminRole
)

// roleNames are the role names role_bindings.role allows, in Roles bit order.
var roleNames = [...]string{"viewer", "operator", "approver", "admin"}

// rolePerms is what each role grants. Approver is an add-on: it grants only
// Approve, so it is bound next to viewer or operator.
var rolePerms = map[Roles][]Perm{
	Viewer:    {View},
	Operator:  {View, Operate},
	Approver:  {Approve},
	AdminRole: {View, Operate, Approve, Admin},
}

// ParseRoles returns the set of the named roles. Names that are not roles
// grant nothing.
func ParseRoles(names []string) Roles {
	var r Roles
	for _, n := range names {
		for i, name := range roleNames {
			if n == name {
				r |= 1 << i
			}
		}
	}
	return r
}

// Names returns the role names in r, in a fixed order.
func (r Roles) Names() []string {
	var out []string
	for i, name := range roleNames {
		if r&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	return out
}

// Allows reports whether one of the roles in r grants p. Public and
// Authenticated are not granted by roles: requirePerm decides them.
func (r Roles) Allows(p Perm) bool {
	for role, perms := range rolePerms {
		if r&role == 0 {
			continue
		}
		for _, q := range perms {
			if q == p {
				return true
			}
		}
	}
	return false
}

// Granting returns the names of the roles that grant p, for error messages.
func Granting(p Perm) string {
	var names []string
	for i, name := range roleNames {
		if Roles(1 << i).Allows(p) {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}
