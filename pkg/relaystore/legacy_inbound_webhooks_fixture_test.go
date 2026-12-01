// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
)

func (s *Store) SetAliasWebhookTargetForTest(ctx context.Context, aliasID, endpointID int64, did string) error {
	res, err := s.execAccountWrite(ctx,
		`UPDATE email_aliases SET target_type = 'webhook', webhook_endpoint_id = ?
		  WHERE id = ? AND did = ?`,
		endpointID, aliasID, did,
	)
	if err != nil {
		return fmt.Errorf("set alias webhook target (test): %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrAliasNotFound
	}
	return nil
}
