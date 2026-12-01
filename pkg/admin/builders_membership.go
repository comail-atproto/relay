// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Bulwark assertions authorize only the dedicated membership read. They are
// independent of Accounts sessions and cannot authorize account routes.
func (a *API) SetBuildersMembershipSecret(secret []byte) {
	a.buildersMembershipSecret = append([]byte(nil), secret...)
}

func (a *API) membershipSubject(r *http.Request) string {
	if len(a.buildersMembershipSecret) < 32 || r.Method != "GET" {
		return ""
	}
	proof := r.Header.Get("X-Comail-Membership-Assertion")
	if len(proof) > 4096 {
		return ""
	}
	claims := &jwt.RegisteredClaims{}
	token, err := jwt.ParseWithClaims(proof, claims, func(*jwt.Token) (any, error) { return a.buildersMembershipSecret, nil }, jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer("comail-bulwark"), jwt.WithAudience("comail-builders-membership"), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !token.Valid || claims.IssuedAt == nil || claims.ExpiresAt == nil || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > time.Minute {
		return ""
	}
	if !validMembershipDID(claims.Subject) {
		return ""
	}
	return claims.Subject
}

func validMembershipDID(did string) bool {
	prefix := "did:plc:"
	if strings.HasPrefix(did, "did:web:") {
		prefix = "did:web:"
	}
	return strings.HasPrefix(did, prefix) && len(did) > len(prefix) && !strings.ContainsAny(did, " \t\r\n")
}

func (a *API) handleBuildersMembership(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	did := buildersMembershipSubject(r)
	if did == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()
	member, err := a.store.GetMember(ctx, did)
	if err != nil {
		http.Error(w, "membership unavailable", http.StatusServiceUnavailable)
		return
	}
	enrolled := false
	if member != nil && member.DID == did {
		switch member.Status {
		case relaystore.StatusNoDomain, relaystore.StatusPending, relaystore.StatusActive, relaystore.StatusSuspended:
			enrolled = true
		}
	}
	writeJSON(w, http.StatusOK, struct {
		DID      string `json:"did"`
		Enrolled bool   `json:"enrolled"`
	}{DID: did, Enrolled: enrolled})
}
