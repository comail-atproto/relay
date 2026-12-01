// SPDX-License-Identifier: AGPL-3.0-or-later
package admincontrol

import (
	"context"
	"net/http"
)

// OperatorIdentitySource records how an admin request authenticated.
type OperatorIdentitySource string

const (
	// IdentitySourceAtproto uses an operator OAuth session with DID and role.
	IdentitySourceAtproto OperatorIdentitySource = "atproto"
	// IdentitySourceTailscale uses an allowlisted Tailscale login without an atproto DID or role.
	IdentitySourceTailscale OperatorIdentitySource = "tailscale"
	// IdentitySourceBearer uses the admin bearer token without a human identity.
	IdentitySourceBearer OperatorIdentitySource = "bearer"
)

// OperatorIdentity is the authenticated principal for an admin request,
// injected into the request context by the dashboard gate.
type OperatorIdentity struct {
	DID    string // atproto DID; only for IdentitySourceAtproto
	Login  string // Tailscale login; only for IdentitySourceTailscale
	Role   string // admin, operator or viewer; atproto only
	Source OperatorIdentitySource
}

type operatorIdentityCtxKey struct{}

// WithOperatorIdentity binds the principal already verified by the operator gate.
func WithOperatorIdentity(r *http.Request, id OperatorIdentity) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), operatorIdentityCtxKey{}, id))
}
func OperatorIdentityFrom(ctx context.Context) (OperatorIdentity, bool) {
	id, ok := ctx.Value(operatorIdentityCtxKey{}).(OperatorIdentity)
	return id, ok
}

// Actor returns the DID, Tailscale login or "machine" for audit attribution.
// Missing identity returns "unknown".
func (id OperatorIdentity) Actor() string {
	switch id.Source {
	case IdentitySourceAtproto:
		if id.DID != "" {
			return id.DID
		}
	case IdentitySourceTailscale:
		if id.Login != "" {
			return id.Login
		}
	case IdentitySourceBearer:
		return "machine"
	}
	return "unknown"
}
