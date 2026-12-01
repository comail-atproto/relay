// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import "strings"

// withSQLitePragmas appends modernc.org/sqlite `_pragma=<expr>` query
// params to the DSN. Idempotent: if a pragma with the same target is
// already present, it's left alone. Preserves any existing query
// params on the DSN.
//
// modernc.org/sqlite parses these at connection-open time and runs the
// PRAGMA before the connection is returned to the pool — which is what
// guarantees every pooled connection has the timeout set, not just the
// first one we run db.Exec() on.
//
// Special case: `:memory:` and `file::memory:` DSNs use the
// per-connection in-memory database. We still inject pragmas onto
// those so test rigs see identical behavior to production.
func withSQLitePragmas(dsn string, pragmas ...string) string {
	// Bare `:memory:` is a magic literal — converting to a URI keeps
	// the in-memory semantics and lets us attach query params. Mirrors
	// what the driver internally does for the no-param `:memory:` case.
	if dsn == ":memory:" {
		dsn = "file::memory:"
	}

	existing := ""
	separator := "?"
	if i := strings.IndexByte(dsn, '?'); i >= 0 {
		existing = dsn[i+1:]
		separator = "&"
	}

	// Skip any pragma whose target (the name before the `(`) already
	// appears in existing params, so callers can pre-populate the DSN
	// with a different busy_timeout for tests without us overwriting.
	var add []string
	for _, p := range pragmas {
		target := p
		if i := strings.IndexByte(p, '('); i > 0 {
			target = p[:i]
		}
		if hasPragmaTarget(existing, target) {
			continue
		}
		add = append(add, "_pragma="+p)
	}
	if len(add) == 0 {
		return dsn
	}
	return dsn + separator + strings.Join(add, "&")
}

// hasPragmaTarget reports whether `query` already contains a
// `_pragma=<target>(...)` param. Match is on the target name, so a
// caller-supplied `busy_timeout(9000)` short-circuits our default
// `busy_timeout(5000)` rather than producing two competing pragmas.
func hasPragmaTarget(query, target string) bool {
	for _, raw := range strings.Split(query, "&") {
		v, ok := strings.CutPrefix(raw, "_pragma=")
		if !ok {
			continue
		}
		if i := strings.IndexByte(v, '('); i > 0 {
			v = v[:i]
		}
		if v == target {
			return true
		}
	}
	return false
}
