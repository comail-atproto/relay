// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"

	"github.com/comail-atproto/comail-relay/pkg/marque"
)

type relayMarqueDomainVerifier struct{ client *marque.Client }

func (v relayMarqueDomainVerifier) IsRegistered(ctx context.Context, did, domain string) (bool, error) {
	if v.client == nil {
		return false, nil
	}
	pds, err := v.client.ResolvePDS(ctx, did)
	if err != nil {
		return false, err
	}
	result, err := v.client.DetectMarqueDomain(ctx, did, pds, domain)
	return result.Detected, err
}
