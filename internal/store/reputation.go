// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"fmt"
)

// ReputationSubjects includes attested and previously labeled DIDs so the sweep
// can also withdraw orphaned endorsements. Keyset pagination bounds each read.
func (s *Store) ReputationSubjects(ctx context.Context, after string, limit int) ([]string, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT did FROM (
 SELECT did FROM attestations WHERE did > ? UNION SELECT uri AS did FROM labels WHERE uri > ?
 ) ORDER BY did LIMIT ?`, after, after, limit)
	if err != nil {
		return nil, fmt.Errorf("list reputation subjects: %w", err)
	}
	defer rows.Close()
	var dids []string
	for rows.Next() {
		var did string
		if err := rows.Scan(&did); err != nil {
			return nil, err
		}
		dids = append(dids, did)
	}
	return dids, rows.Err()
}
