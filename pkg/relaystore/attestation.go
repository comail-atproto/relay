// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type AttestationState struct {
	RKey        string
	PublishedAt time.Time
}

func (s *Store) GetAttestationState(ctx context.Context, domain string) (*AttestationState, error) {
	var rkey, publishedAt string
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT attestation_rkey, attestation_published_at FROM member_domains WHERE domain = ?`,
		domain,
	).Scan(&rkey, &publishedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get attestation state: %w", err)
	}
	return &AttestationState{RKey: rkey, PublishedAt: parseTime(publishedAt)}, nil
}
