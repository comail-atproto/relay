// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import "strings"

// withSQLitePragmas mirrors the same-named helper in
// internal/relaystore/dsn.go. The two packages don't share a
// common parent so we duplicate the 30-LOC helper rather than
// introduce a new shared dependency just for DSN munging — both
// copies must change together if the syntax shifts. See the
// relaystore copy for the full rationale.
func withSQLitePragmas(dsn string, pragmas ...string) string {
	if dsn == ":memory:" {
		dsn = "file::memory:"
	}

	existing := ""
	separator := "?"
	if i := strings.IndexByte(dsn, '?'); i >= 0 {
		existing = dsn[i+1:]
		separator = "&"
	}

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
