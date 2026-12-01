// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"encoding/json"
	"fmt"
)

// Recipient identifies the target of a queued message. Today only the
// Email field is populated; the DID field is a forward-looking seam for
// Permissioned Data recipient resolution.
type Recipient struct {
	Email string `json:"email"`
	DID   string `json:"did,omitempty"`
}

func NewRecipientFromEmail(email string) Recipient {
	return Recipient{Email: email}
}

func (r Recipient) String() string { return r.Email }

func (r Recipient) IsZero() bool { return r.Email == "" && r.DID == "" }

// UnmarshalJSON accepts both a bare JSON string (legacy spool format)
// and a full {"email":"…","did":"…"} object.
func (r *Recipient) UnmarshalJSON(data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("empty recipient JSON")
	}
	switch data[0] {
	case '"':
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		r.Email = s
		return nil
	case '{':
		type alias Recipient
		var a alias
		if err := json.Unmarshal(data, &a); err != nil {
			return err
		}
		*r = Recipient(a)
		return nil
	default:
		return fmt.Errorf("recipient: unexpected JSON type %q", data[0])
	}
}
