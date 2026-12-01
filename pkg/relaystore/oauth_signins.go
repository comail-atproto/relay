// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Flow strings are part of the stored audit history and admin JSON
// contract; changing them requires coordinating dashboard readers.
const (
	OAuthFlowAttestation      = "attestation"       // user published an email.atmos.attestation record
	OAuthFlowRecovery         = "recovery"          // /recover handed off to /account/manage via OAuth
	OAuthFlowEnrollAuth       = "enroll_auth"       // wizard verified DID ownership before enrollment
	OAuthFlowSignup           = "signup"            // account-first /signup created an unverified member
	OAuthFlowMarqueDNS        = "marque_dns"        // published Atmosphere DNS to at.marque.dns
	OAuthFlowOperator         = "operator"          // operator OAuth sign-in to the private network admin host
	OAuthFlowBuild            = "build"             // build.comail.at console SSO sign-in
	OAuthFlowMarketingPreview = "marketing_preview" // invited external reviewer sign-in; no member account
)

// OAuthSignin is one append-only row in oauth_signins.
type OAuthSignin struct {
	ID        int64
	DID       string
	Handle    string // resolved at signin time; empty if resolver was offline
	PDS       string // PDS host URL the OAuth completed against
	Domain    string // member-claimed domain when known (attestation/recovery)
	Flow      string // OAuthFlow* constant
	CreatedAt time.Time
}

// ListOAuthSignins returns rows ordered newest-first, optionally bounded
// by since (zero = no lower bound) and limit (<=0 = default 500, capped
// at 5000 to keep the admin endpoint response bounded).
func (s *Store) ListOAuthSignins(ctx context.Context, since time.Time, limit int) ([]OAuthSignin, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}

	var (
		rows *sql.Rows
		err  error
	)
	if since.IsZero() {
		rows, err = s.accountsDB.QueryContext(ctx,
			`SELECT id, did, handle, pds, domain, flow, created_at
			 FROM oauth_signins
			 ORDER BY created_at DESC, id DESC
			 LIMIT ?`,
			limit,
		)
	} else {
		rows, err = s.accountsDB.QueryContext(ctx,
			`SELECT id, did, handle, pds, domain, flow, created_at
			 FROM oauth_signins
			 WHERE created_at >= ?
			 ORDER BY created_at DESC, id DESC
			 LIMIT ?`,
			formatTime(since), limit,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("list oauth signins: %w", err)
	}
	defer rows.Close()

	var out []OAuthSignin
	for rows.Next() {
		var s OAuthSignin
		var createdAt string
		if err := rows.Scan(&s.ID, &s.DID, &s.Handle, &s.PDS, &s.Domain, &s.Flow, &createdAt); err != nil {
			return nil, fmt.Errorf("scan oauth signin: %w", err)
		}
		s.CreatedAt = parseTime(createdAt)
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate oauth signins: %w", err)
	}
	return out, nil
}
