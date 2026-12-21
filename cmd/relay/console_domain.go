// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"net"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/domain"
	"github.com/comail-atproto/comail-relay/pkg/marque"
	"github.com/comail-atproto/comail-relay/pkg/marque/uiadapter"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// Configure before the private listener starts; Accounts never receives the
// signing keys, labeler credential or PDS transport used by these projections.
func configureConsoleDomainPolicy(api *admin.API, cfg *RelayConfig, labels *relay.LabelChecker, resolver *relay.DIDResolver, invalidateDKIMDNS func(string)) {
	marqueClient := marque.NewClient(ssrfguard.NewClient(10*time.Second), "", 0)
	marqueReader := uiadapter.MarqueDetectorAdapter{C: marqueClient}
	deps := admin.ConsoleDomainDependencies{
		MarquePurchaseLister: marqueReader,
		DNSVerifier:          dns.NewVerifier(net.DefaultResolver),
		ControlVerifier:      domain.NewVerifier(relay.HandleResolverAdapter{R: resolver}, net.DefaultResolver),
		MarqueDetector:       marqueReader,
		InvalidateDKIMDNS:    invalidateDKIMDNS,
		RelayPublicIP:        cfg.RelayPublicIP,
	}
	if cfg.LabelerURL != "" && cfg.LabelerAdminToken != "" {
		deps.LabelReverifier = labels
	}
	api.SetConsoleDomainDependencies(deps)
}
