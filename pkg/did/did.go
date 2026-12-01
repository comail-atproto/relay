// SPDX-License-Identifier: AGPL-3.0-or-later

// Package did provides shared DID syntax validation across the codebase.
//
// History: prior to this package, three places had their own copy of a DID
// regex (internal/admin/api.go, internal/server/diagnostics.go,
// internal/label/validate.go), and the copies disagreed on whether did:web
// could contain percent-encoded characters. The label-side regex permitted
// %3A (port encoding, per atproto spec) while the admin-side regex
// rejected it — meaning a member could enroll with a port-encoded did:web,
// pass labeler verification, then trip 400-bad-DID on every subsequent
// admin lookup. This package collapses those copies into a single source
// of truth.
package did

import "regexp"

// MaxLength is the upper bound on a DID's byte length.
//
// Neither did:plc nor did:web specify an upper bound, but did:web reuses
// DNS hostnames so the DNS limit (253 bytes) is the natural cap. Without
// a length cap, an attacker could submit gigabyte-long did:web values
// and exhaust label-table writes / log-line buffers.
//
// did:plc is fixed at 32 bytes (did:plc: + 24-char base32) so the cap
// only really matters for did:web, but applying it uniformly keeps the
// validation rule simple to reason about.
const MaxLength = 253

var (
	// plcRe matches did:plc: followed by exactly 24 base32-lower characters.
	// PLC encodes a SHA-256 prefix in base32 so the length is fixed.
	plcRe = regexp.MustCompile(`^did:plc:[a-z2-7]{24}$`)

	// webRe matches did:web with the spec-permitted character set:
	//   - alphanumerics + . _ - for hostnames
	//   - : for path separators (did:web:host:path)
	//   - % for percent-encoded host segments (e.g. %3A for port :)
	//
	// The {1,253} length bound matches MaxLength minus the "did:web:" prefix
	// only roughly — the outer Valid() function enforces the strict cap, this
	// regex is just a syntactic floor.
	webRe = regexp.MustCompile(`^did:web:[a-zA-Z0-9._:%-]{1,253}$`)
)

// Valid reports whether s is a syntactically valid did:plc or did:web.
//
// Length is capped at MaxLength bytes; anything longer is rejected
// without running the regex (cheap-fail for adversarial input).
func Valid(s string) bool {
	if len(s) == 0 || len(s) > MaxLength {
		return false
	}
	return plcRe.MatchString(s) || webRe.MatchString(s)
}
