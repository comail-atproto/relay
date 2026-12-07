// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// When Relay forwards an alias with VERPSigner configured, it signs
// the envelope sender with the alias ID.
//
//     bounces+alias+<id-token>+<ts>+<tag>@<relayDomain>
//
// The first field is the fixed alias marker. Member hashes are 16
// lowercase hex characters, so the marker is distinct. ParseAndVerify
// checks the same HMAC and binds the token to this alias. The token
// contains the numeric alias ID. It omits the target address and
// owner DID.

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
// forward using the verpTag HMAC that ParseAndVerify checks.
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
