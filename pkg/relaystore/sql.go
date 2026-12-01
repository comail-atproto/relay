// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"database/sql"
	"encoding/json"
)

// SQLDB lends the existing connection pool to application-owned query packages.
// The Store retains ownership; callers must not close the returned pool.
func (s *Store) SQLDB() *sql.DB { return s.db }

// Pass batches to json_each without using a bind parameter for every ID.
func sqlIDs[T string | int64](ids []T) string {
	encoded, _ := json.Marshal(ids) // These element types always encode.
	return string(encoded)
}
