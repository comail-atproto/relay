// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Alias forward-bounce VERP tokens (chainlink #1100 part 4/5).
//
// When the relay forwards mail for an email alias and a VERPSigner is
// configured, the outbound envelope sender is a signed token bound to
// the ALIAS ID:
//
//	bounces+alias+<id-token>+<ts>+<tag>@<relayDomain>
//
// The token deliberately rides the existing signed 4-field VERP format
// (verpauth.go): field[0] is the fixed marker "alias" instead of a
// member hash, field[1] is the alias id instead of a recipient hash,
// and ts/tag are produced by the SAME verpTag HMAC. That means the
// UNCHANGED production VERPSigner.ParseAndVerify gate authenticates
// alias bounces exactly the way it authenticates member bounces (the
// two-sided lesson from #1370/#1377), and the HMAC binds the alias id —
// re-pointing a signed bounce at a different alias fails verification.
//
// The marker can never collide with the member token space: member
// hashes are exactly 16 lowercase hex characters, and "alias" is
// neither 16 characters nor hex.
//
// Privacy (chainlink #1081): the token carries ONLY the numeric alias
// id — never the alias target address, the owner DID, or even a hash of
// either — so a bounce Return-Path cannot become an address oracle.

import (
	"fmt"
	"strconv"
)

// aliasVERPMarker occupies the member-hash field slot of the signed VERP
// format to mark alias forward-bounce tokens.
const aliasVERPMarker = "alias"

// aliasIDTokenLen is the fixed width of the alias-id field: 16 lowercase
// hex characters (zero-padded uint64). Lowercase hex matches the member/
// recipient hash alphabet, so a lowercasing MTA cannot corrupt the field
// (ParseAndVerify only case-folds the ts/tag fields).
const aliasIDTokenLen = 16

// aliasIDToken encodes an alias row id as the fixed-width field value.
func aliasIDToken(aliasID int64) string {
	return fmt.Sprintf("%0*x", aliasIDTokenLen, uint64(aliasID))
}

// AliasReturnPath generates the signed VERP Return-Path for an alias
// forward. The tag is computed by the same verpTag HMAC ParseAndVerify
// checks, so the production verifier authenticates this token without
// any format change for non-alias mail.
func (v *VERPSigner) AliasReturnPath(aliasID int64, relayDomain string) string {
	idToken := aliasIDToken(aliasID)
	ts := verpEncodeTimestamp(v.now())
	tag := v.verpTag(ts, aliasVERPMarker, idToken)
	return fmt.Sprintf("bounces+%s+%s+%s+%s@%s",
		aliasVERPMarker, idToken, ts, tag, relayDomain)
}

// AliasIDFromVERP interprets the two leading fields ParseAndVerify
// returned. ok=false means "not an alias token" — the caller continues
// down the member-bounce path. Only call this with fields that already
// passed ParseAndVerify: this function decodes, it does not
// authenticate.
func AliasIDFromVERP(memberHash, recipientHash string) (int64, bool) {
	if memberHash != aliasVERPMarker || len(recipientHash) != aliasIDTokenLen {
		return 0, false
	}
	id, err := strconv.ParseUint(recipientHash, 16, 63)
	if err != nil {
		return 0, false
	}
	return int64(id), true
}
