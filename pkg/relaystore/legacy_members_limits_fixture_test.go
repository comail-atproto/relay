// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"time"
)

func (s *Store) SetMemberLimits(ctx context.Context, did string, hourlyLimit, dailyLimit int) error {
	if did == "" {
		return fmt.Errorf("set member limits: did required")
	}
	_, err := s.execAccountWrite(ctx,
		`UPDATE members SET hourly_limit = ?, daily_limit = ?, updated_at = ? WHERE did = ?`,
		hourlyLimit, dailyLimit, formatTime(time.Now().UTC()), did,
	)
	if err != nil {
		return fmt.Errorf("set member limits: %w", err)
	}
	return nil
}

func (s *Store) ResetMemberLimits(ctx context.Context, did string) error {
	if did == "" {
		return fmt.Errorf("reset member limits: did required")
	}
	_, err := s.execAccountWrite(ctx,
		`UPDATE members SET hourly_limit = ?, daily_limit = ?, updated_at = ? WHERE did = ?`,
		DefaultHourlyLimit, DefaultDailyLimit, formatTime(time.Now().UTC()), did,
	)
	if err != nil {
		return fmt.Errorf("reset member limits: %w", err)
	}
	return nil
}
