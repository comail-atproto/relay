// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
)

func (s *Store) SetDomainLimits(ctx context.Context, did, domain string, hourlyLimit, dailyLimit int) error {
	if did == "" || domain == "" {
		return fmt.Errorf("set domain limits: did and domain required")
	}
	res, err := s.execAccountWrite(ctx,
		`UPDATE member_domains SET hourly_limit_override = ?, daily_limit_override = ? WHERE did = ? AND domain = ?`,
		hourlyLimit, dailyLimit, did, domain,
	)
	if err != nil {
		return fmt.Errorf("set domain limits: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set domain limits rows: %w", err)
	}
	if n == 0 {
		return ErrDomainLimitTargetNotFound
	}
	return nil
}

func (s *Store) ResetDomainLimits(ctx context.Context, did, domain string) error {
	if did == "" || domain == "" {
		return fmt.Errorf("reset domain limits: did and domain required")
	}
	res, err := s.execAccountWrite(ctx,
		`UPDATE member_domains SET hourly_limit_override = 0, daily_limit_override = 0 WHERE did = ? AND domain = ?`,
		did, domain,
	)
	if err != nil {
		return fmt.Errorf("reset domain limits: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("reset domain limits rows: %w", err)
	}
	if n == 0 {
		return ErrDomainLimitTargetNotFound
	}
	return nil
}
