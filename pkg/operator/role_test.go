// SPDX-License-Identifier: AGPL-3.0-or-later

package operator

import "testing"

func TestParseRole(t *testing.T) {
	cases := []struct {
		in   string
		want Role
		ok   bool
	}{
		{"viewer", RoleViewer, true},
		{"operator", RoleOperator, true},
		{"admin", RoleAdmin, true},
		{"ADMIN", RoleAdmin, true},
		{"  Operator  ", RoleOperator, true},
		{"", RoleNone, false},
		{"owner", RoleNone, false},
		{"superadmin", RoleNone, false},
		{"none", RoleNone, false},
	}
	for _, c := range cases {
		got, ok := ParseRole(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("ParseRole(%q) = (%q,%v), want (%q,%v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestRoleCan(t *testing.T) {
	// Full permission matrix. RoleNone denies everything (fail-closed).
	matrix := map[Role]map[Action]bool{
		RoleNone:     {ActionView: false, ActionModerate: false, ActionDestructive: false, ActionManageOperators: false},
		RoleViewer:   {ActionView: true, ActionModerate: false, ActionDestructive: false, ActionManageOperators: false},
		RoleOperator: {ActionView: true, ActionModerate: true, ActionDestructive: false, ActionManageOperators: false},
		RoleAdmin:    {ActionView: true, ActionModerate: true, ActionDestructive: true, ActionManageOperators: true},
	}
	for role, acts := range matrix {
		for act, want := range acts {
			if got := role.Can(act); got != want {
				t.Errorf("%q.Can(%q) = %v, want %v", role, act, got, want)
			}
		}
	}
}

func TestRoleCanUnknownActionDenied(t *testing.T) {
	// An unrecognized action must be denied even for admin (fail-closed),
	// so adding a new privileged route without updating Can never silently
	// grants access.
	if RoleAdmin.Can(Action("delete_everything")) {
		t.Error("admin should be denied an unknown action (fail-closed)")
	}
	if RoleAdmin.Can(Action("")) {
		t.Error("admin should be denied the empty action")
	}
}

func TestRoleIsOperator(t *testing.T) {
	for _, r := range []Role{RoleViewer, RoleOperator, RoleAdmin} {
		if !r.IsOperator() {
			t.Errorf("%q.IsOperator() = false, want true", r)
		}
	}
	if RoleNone.IsOperator() {
		t.Error("RoleNone.IsOperator() = true, want false")
	}
	if Role("bogus").IsOperator() {
		t.Error("bogus.IsOperator() = true, want false")
	}
}
