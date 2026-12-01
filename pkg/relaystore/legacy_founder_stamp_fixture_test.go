// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"log"
	"time"
)

func (s *Store) StampFounderIfEligible(ctx context.Context, did string) (bool, error) {
	return s.stampFounderIfEligibleAt(ctx, did, time.Now().UTC())
}

func (s *Store) stampFounderIfEligibleAt(ctx context.Context, did string, now time.Time) (bool, error) {
	if !now.Before(foundingMemberCutoffTime) {
		return false, nil
	}
	res, err := s.execAccountWrite(ctx, `
		UPDATE members
		SET founding_member = 1
		WHERE did = ?
		  AND founding_member = 0
		  AND status = ?
		  AND EXISTS (
		      SELECT 1 FROM member_domains md
		      WHERE md.did = members.did
		        AND md.attestation_published_at != ''
		  )
	`, did, StatusActive)
	if err != nil {
		return false, fmt.Errorf("stamp founder did=%s: %w", did, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("stamp founder rows-affected did=%s: %w", did, err)
	}
	if n > 0 {
		log.Printf("founder.stamp: did=%s eligible=true cutoff=%s", did, foundingMemberCutoffTime.Format(time.RFC3339))
	}
	return n > 0, nil
}
