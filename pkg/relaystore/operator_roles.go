// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// --- Operator roles (admin-surface RBAC) ---

// OperatorRole returns the role string granted to did, or "" when did is not an
// operator (no row, or revoked). Callers validate/parse the role via
// internal/operator before trusting it. This is looked up per-request so a
// revoked role takes effect on the operator's next request without rotating
// any session secret.
func (s *Store) OperatorRole(ctx context.Context, did string) (string, error) {
	var role string
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT role FROM operator_roles WHERE did = ?`, did,
	).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("operator role for did: %w", err)
	}
	return role, nil
}
