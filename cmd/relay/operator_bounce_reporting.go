// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type operatorBounceReportingRequest struct {
	DID string `json:"did"`
}

// This optional read leaves older operator clients and readiness checks intact.
// The authority verifies the signed operator session and current view permission.
func registerOperatorBounceReporting(server *appcontrol.Server, service admin.BounceReportingService) {
	appcontrol.RegisterReadOnly(server, "GetBounceReporting", func(ctx context.Context, input operatorBounceReportingRequest) (*relaystore.BounceReportingStatus, error) {
		if !strings.HasPrefix(input.DID, "did:") || strings.ContainsAny(input.DID, "/\x00\r\n") {
			return nil, appcontrol.ErrInvalid
		}
		status, err := service.GetBounceReporting(ctx, input.DID)
		if err != nil || status == nil {
			return status, err
		}
		result := *status
		result.Destinations = slices.Clone(status.Destinations)
		for i, destination := range result.Destinations {
			u, err := url.Parse(destination.URL)
			result.Destinations[i].URL = ""
			if err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil {
				// Webhook paths can be credentials. Operators see the origin only.
				result.Destinations[i].URL = u.Scheme + "://" + u.Host
			}
		}
		return &result, nil
	})
}
