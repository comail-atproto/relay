// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"log"
	"time"
)

func (s *Store) SetAttestationPublished(ctx context.Context, domain, rkey string, at time.Time) error {
	res, err := s.execAccountWrite(ctx,
		`UPDATE member_domains SET attestation_rkey = ?, attestation_published_at = ? WHERE domain = ?`,
		rkey, formatTime(at), domain,
	)
	if err != nil {
		return fmt.Errorf("set attestation published: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set attestation rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("domain %q not registered", domain)
	}
	// Founder eligibility requires an active account, a published domain and
	// the configured cutoff. Stamping is best effort after the publish write;
	// lookup and stamp failures are logged without failing that write.
	var did string
	if derr := s.accountsDB.QueryRowContext(ctx,
		`SELECT did FROM member_domains WHERE domain = ?`, domain,
	).Scan(&did); derr != nil {
		log.Printf("founder.stamp: post-attestation-publish did-lookup domain=%s err=%v", domain, derr)
		return nil
	}
	if _, stampErr := s.StampFounderIfEligible(ctx, did); stampErr != nil {
		log.Printf("founder.stamp: post-attestation-publish did=%s domain=%s err=%v", did, domain, stampErr)
	}
	return nil
}
