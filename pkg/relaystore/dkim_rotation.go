// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
)

// DKIMEncryptionRotateResult counts rows with legacy private keys encrypted
// and rows skipped because their keys were encrypted, empty, or changed.
type DKIMEncryptionRotateResult struct {
	Rotated int `json:"rotated"`
	Skipped int `json:"skipped"`
}

// RotateLegacyDKIMRows encrypts legacy PKCS8 private keys using PIIKey,
// leaving empty or magic-prefixed encrypted columns unchanged. A configured
// key is required. Both key columns are updated atomically for each domain;
// rows commit separately so a retry can resume after a partial failure.
func (s *Store) RotateLegacyDKIMRows(ctx context.Context) (DKIMEncryptionRotateResult, error) {
	var res DKIMEncryptionRotateResult
	if len(s.piiKey) == 0 {
		return res, fmt.Errorf("RotateLegacyDKIMRows: no PIIKey configured")
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT domain, selector, dkim_rsa_privkey, dkim_ed_privkey FROM domain_mail_state`,
	)
	if err != nil {
		return res, fmt.Errorf("scan domain mail state: %w", err)
	}
	type rowSnap struct {
		domain, selector string
		rsa, ed          []byte
	}
	var snaps []rowSnap
	for rows.Next() {
		var r rowSnap
		if err := rows.Scan(&r.domain, &r.selector, &r.rsa, &r.ed); err != nil {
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
		rsaLegacy := len(r.rsa) > 0 && r.rsa[0] != encBytesMagic && r.rsa[0] != boundBytesMagic
		edLegacy := len(r.ed) > 0 && r.ed[0] != encBytesMagic && r.ed[0] != boundBytesMagic
		if !rsaLegacy && !edLegacy {
			res.Skipped++
			continue
		}
		newRSA := r.rsa
		newEd := r.ed
		if rsaLegacy {
			enc, err := s.encryptPrivateDKIM(r.rsa, r.domain, "dkim_rsa_privkey")
			if err != nil {
				return res, fmt.Errorf("encrypt rsa for %s: %w", r.domain, err)
			}
			newRSA = enc
		}
		if edLegacy {
			enc, err := s.encryptPrivateDKIM(r.ed, r.domain, "dkim_ed_privkey")
			if err != nil {
				return res, fmt.Errorf("encrypt ed for %s: %w", r.domain, err)
			}
			newEd = enc
		}
		result, err := s.db.ExecContext(ctx,
			`UPDATE domain_mail_state SET dkim_rsa_privkey = ?, dkim_ed_privkey = ?
			WHERE domain = ? AND selector = ? AND dkim_rsa_privkey = ? AND dkim_ed_privkey = ?`,
			newRSA, newEd, r.domain, r.selector, r.rsa, r.ed,
		)
		if err != nil {
			return res, fmt.Errorf("update %s: %w", r.domain, err)
		}
		if n, err := result.RowsAffected(); err != nil {
			return res, fmt.Errorf("count updated rows for %s: %w", r.domain, err)
		} else if n == 0 {
			res.Skipped++
			continue
		}
		res.Rotated++
	}
	return res, nil
}
