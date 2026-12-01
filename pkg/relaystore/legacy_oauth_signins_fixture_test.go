// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"time"
)

func (s *Store) RecordOAuthSignin(ctx context.Context, signin *OAuthSignin) error {
	if signin == nil || signin.DID == "" || signin.Flow == "" {
		return fmt.Errorf("record oauth signin: did and flow required")
	}
	created := signin.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	_, err := s.execAccountWrite(ctx,
		`INSERT INTO oauth_signins (did, handle, pds, domain, flow, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		signin.DID, signin.Handle, signin.PDS, signin.Domain, signin.Flow,
		formatTime(created),
	)
	if err != nil {
		return fmt.Errorf("insert oauth signin: %w", err)
	}
	return nil
}
