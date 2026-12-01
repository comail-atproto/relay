// SPDX-License-Identifier: AGPL-3.0-or-later
package marque

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

// VerifyAttestation reuses the guarded PDS transport to check the public
// membership record against the enrolled domain's current selectors.
// An absent record returns a zero time. Read failures and mismatches return errors.
func (c *Client) VerifyAttestation(ctx context.Context, did, domain, selector string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	pds, err := c.ResolvePDS(ctx, did)
	if err != nil {
		return time.Time{}, err
	}
	env, found, err := c.getRecordEnvelope(ctx, pds, did, "email.atmos.attestation", domain)
	if err != nil || !found {
		return time.Time{}, err
	}
	if env.URI != "at://"+did+"/email.atmos.attestation/"+domain {
		return time.Time{}, fmt.Errorf("attestation URI does not match enrolled domain")
	}
	if _, err := syntax.ParseCID(env.CID); err != nil {
		return time.Time{}, fmt.Errorf("invalid attestation CID: %w", err)
	}
	var record struct {
		Type          string    `json:"$type"`
		Domain        string    `json:"domain"`
		DKIMSelectors []string  `json:"dkimSelectors"`
		RelayMember   bool      `json:"relayMember"`
		CreatedAt     time.Time `json:"createdAt"`
	}
	if err := json.Unmarshal(env.Value, &record); err != nil {
		return time.Time{}, fmt.Errorf("decode attestation: %w", err)
	}
	if record.Type != "email.atmos.attestation" || record.Domain != domain || !record.RelayMember || record.CreatedAt.IsZero() || selector == "" ||
		!slices.Contains(record.DKIMSelectors, selector+"r") || !slices.Contains(record.DKIMSelectors, selector+"e") {
		return time.Time{}, fmt.Errorf("attestation does not match enrolled domain and selectors")
	}
	return record.CreatedAt, nil
}
