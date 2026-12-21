// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"time"
)

// CountSentinelAnomalies counts alerts that contribute to sender trust,
// including resolved alerts. It excludes alert-only rules and reviewed false positives.
func (s *Store) CountSentinelAnomalies(ctx context.Context, did string, since time.Time) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sentinel_alerts a
		WHERE member_did = ? AND created_at >= ? AND rule_name <> ?
		AND NOT EXISTS (SELECT 1 FROM sentinel_alert_reviews r WHERE r.alert_id = a.id)`,
		did, since.UTC().Format(time.RFC3339), SentinelRuleTransactionalBypass).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count Sentinel anomalies: %w", err)
	}
	return n, nil
}
