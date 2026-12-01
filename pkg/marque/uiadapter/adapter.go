// SPDX-License-Identifier: AGPL-3.0-or-later

// Package uiadapter connects the DNS provider to OAuth session capabilities.
package uiadapter

import (
	"context"
	"errors"

	"github.com/comail-atproto/comail-relay/pkg/marque"
)

// MarqueDetectorAdapter implements the console's registration and DNS probes.
type MarqueDetectorAdapter struct {
	C *marque.Client
}

// Detect checks registration on the user's PDS. Lookup errors reach the caller.
func (a MarqueDetectorAdapter) Detect(ctx context.Context, did, pdsHost, domain string) (bool, error) {
	if a.C == nil {
		return false, nil
	}
	res, err := a.C.DetectMarqueDomain(ctx, did, pdsHost, domain)
	if err != nil {
		return false, err
	}
	return res.Detected, nil
}

// DetectDNSPublished requires both DKIM records at the current selector.
// An existing zone containing only unrelated records is not configured.
func (a MarqueDetectorAdapter) DetectDNSPublished(ctx context.Context, did, pdsHost, domain, dkimSelector string) (bool, error) {
	if a.C == nil {
		return false, nil
	}
	set, _, found, err := a.C.ListDNSRecords(ctx, did, pdsHost, domain)
	if errors.Is(err, marque.ErrDNSRecordDomainMismatch) {
		// A record naming another domain is not this domain's DNS. This
		// probe only displays state, so it reads as not published; the
		// reader has already logged the mismatch.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	return marque.HasComailDKIM(set, dkimSelector), nil
}

// ListUserDomains returns names without exposing provider record types to the UI.
func (a MarqueDetectorAdapter) ListUserDomains(ctx context.Context, did, pdsHost string) ([]string, error) {
	if a.C == nil {
		return nil, nil
	}
	records, err := a.C.ListUserDomains(ctx, did, pdsHost)
	if err != nil {
		return nil, err
	}
	domains := make([]string, 0, len(records))
	for _, record := range records {
		domains = append(domains, record.Domain)
	}
	return domains, nil
}
