// SPDX-License-Identifier: AGPL-3.0-or-later

package jetstream

import "encoding/json"

// Event is a Jetstream WebSocket event.
type Event struct {
	DID    string  `json:"did"`
	TimeUS int64   `json:"time_us"`
	Kind   string  `json:"kind"`
	Commit *Commit `json:"commit,omitempty"`
}

// Commit describes a repository commit event.
type Commit struct {
	Rev        string          `json:"rev"`
	Operation  string          `json:"operation"`
	Collection string          `json:"collection"`
	RKey       string          `json:"rkey"`
	Record     json.RawMessage `json:"record,omitempty"`
	CID        string          `json:"cid,omitempty"`
}

// Attestation is the parsed email.atmos.attestation record.
type Attestation struct {
	Type          string   `json:"$type,omitempty"`
	Domain        string   `json:"domain"`
	DKIMSelectors []string `json:"dkimSelectors"`
	RelayMember   bool     `json:"relayMember,omitempty"`
	CreatedAt     string   `json:"createdAt"`
}
