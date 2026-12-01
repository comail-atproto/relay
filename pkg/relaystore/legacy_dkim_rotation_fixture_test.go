// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"strings"
)

type ForwardToEncryptionRotateResult struct {
	Rotated int `json:"rotated"`
	Skipped int `json:"skipped"`
}

func (s *Store) RotateLegacyForwardToRows(ctx context.Context) (ForwardToEncryptionRotateResult, error) {
	var res ForwardToEncryptionRotateResult
	if len(s.piiKey) == 0 {
		return res, fmt.Errorf("RotateLegacyForwardToRows: no PIIKey configured")
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT domain, forward_to FROM member_domains`,
	)
	if err != nil {
		return res, fmt.Errorf("scan member_domains: %w", err)
	}
	type rowSnap struct {
		domain, forwardTo string
	}
	var snaps []rowSnap
	for rows.Next() {
		var r rowSnap
		if err := rows.Scan(&r.domain, &r.forwardTo); err != nil {
			rows.Close()
			return res, fmt.Errorf("scan row: %w", err)
		}
		snaps = append(snaps, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, fmt.Errorf("iterate: %w", err)
	}

	for _, r := range snaps {
		if r.forwardTo == "" || strings.HasPrefix(r.forwardTo, piiPrefix) {
			res.Skipped++
			continue
		}
		enc, err := s.encryptPrivateText(r.forwardTo, "member_domains", "forward_to", r.domain)
		if err != nil {
			return res, fmt.Errorf("encrypt forward_to for %s: %w", r.domain, err)
		}
		if _, err := s.execAccountWrite(ctx,
			`UPDATE member_domains SET forward_to = ? WHERE domain = ?`,
			enc, r.domain,
		); err != nil {
			return res, fmt.Errorf("update %s: %w", r.domain, err)
		}
		res.Rotated++
	}
	return res, nil
}
