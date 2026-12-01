// SPDX-License-Identifier: AGPL-3.0-or-later
package appcontrol

import (
	"context"

	"github.com/comail-atproto/comail-relay/pkg/operator"
)

// RegisterReadOnly grants only the existing view permission. Unannotated
// operations retain Register's destructive permission and fail closed.
func RegisterReadOnly[In, Out any](server *Server, name string, operation func(context.Context, In) (Out, error)) {
	Register(server, name, operation)
	server.permissions[name] = operator.ActionView
}

// RegisterModeration is for audited operator actions, never identity creation.
func RegisterModeration[In, Out any](server *Server, name string, operation func(context.Context, In) (Out, error)) {
	Register(server, name, operation)
	server.permissions[name] = operator.ActionModerate
}
