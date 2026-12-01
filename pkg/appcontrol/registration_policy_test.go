// SPDX-License-Identifier: AGPL-3.0-or-later
package appcontrol

import (
	"context"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/operator"
)

func TestTypedRegistrationsKeepExplicitPermissions(t *testing.T) {
	server, err := NewServer("operator", testToken, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	operation := func(context.Context, struct{}) (struct{}, error) { return struct{}{}, nil }
	Register(server, "Destructive", operation)
	RegisterReadOnly(server, "ReadOnly", operation)
	RegisterModeration(server, "Moderate", operation)
	for name, want := range map[string]operator.Action{"Destructive": operator.ActionDestructive, "ReadOnly": operator.ActionView, "Moderate": operator.ActionModerate} {
		if server.permissions[name] != want {
			t.Fatalf("%s permission=%v", name, server.permissions[name])
		}
	}
}
