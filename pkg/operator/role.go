// SPDX-License-Identifier: AGPL-3.0-or-later

// Package operator defines the role-based access model for the comail
// operator/admin surface: the Role tiers, the Action permissions each tier
// may perform, and parsing of the bootstrap allowlist. It holds NO database
// or HTTP concerns — relaystore persists roles as opaque strings and the
// admin middleware consumes Role.Can to gate requests — so this package stays
// a small, pure, exhaustively-tested authorization core.
package operator

import "strings"

// Role is an operator's privilege tier, ordered viewer < operator < admin.
// The zero value RoleNone means "not an operator" and is denied everything.
type Role string

const (
	RoleNone     Role = ""         // not an operator — fail-closed default
	RoleViewer   Role = "viewer"   // read-only: dashboards, lists, detail views
	RoleOperator Role = "operator" // viewer + reversible moderation
	RoleAdmin    Role = "admin"    // everything, incl. destructive + operator management
)

// validRoles is the set ParseRole accepts. RoleNone is intentionally absent:
// an empty or unknown role string is a parse failure, not a silent "no access".
var validRoles = map[Role]bool{
	RoleViewer:   true,
	RoleOperator: true,
	RoleAdmin:    true,
}

// ParseRole validates a role string and returns the typed Role. ok is false
// for any unrecognized value (including ""), so callers fail closed on a typo
// rather than granting unintended access. Matching trims surrounding
// whitespace and is case-insensitive.
func ParseRole(s string) (Role, bool) {
	r := Role(strings.ToLower(strings.TrimSpace(s)))
	if validRoles[r] {
		return r, true
	}
	return RoleNone, false
}

// String returns the wire/storage form of the role.
func (r Role) String() string { return string(r) }

// IsOperator reports whether the role is any recognized operator tier (i.e.
// not RoleNone and not an unknown string).
func (r Role) IsOperator() bool { return validRoles[r] }

// Action is a permission-checked capability on the admin surface. The
// middleware maps routes to Actions, keeping the role→permission matrix in one
// auditable place instead of scattered per-handler checks.
type Action string

const (
	// ActionView covers all read-only surface: dashboards, member lists and
	// detail, events, inbound audit, reputation/DMARC, sentinel inspection.
	ActionView Action = "view"
	// ActionModerate covers reversible member moderation: approve/reject,
	// suspend/reactivate.
	ActionModerate Action = "moderate"
	// ActionDestructive covers irreversible or high-impact actions: member
	// deletion, API-key regeneration, sentinel override/escalate.
	ActionDestructive Action = "destructive"
	// ActionManageOperators covers granting and revoking operator roles.
	ActionManageOperators Action = "manage_operators"
)

// Can reports whether the role may perform the action. It is total and
// fail-closed: an unknown Action, or RoleNone, is denied. This is the single
// source of truth for the role→permission matrix:
//
//	            view  moderate  destructive  manage_operators
//	viewer       ✓       -          -              -
//	operator     ✓       ✓          -              -
//	admin        ✓       ✓          ✓              ✓
func (r Role) Can(a Action) bool {
	switch a {
	case ActionView:
		return r == RoleViewer || r == RoleOperator || r == RoleAdmin
	case ActionModerate:
		return r == RoleOperator || r == RoleAdmin
	case ActionDestructive, ActionManageOperators:
		return r == RoleAdmin
	default:
		return false
	}
}
