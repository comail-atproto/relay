// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func initialProviderHoldReason(provider string) string {
	if provider == relaystore.ProviderMicrosoft {
		return "Microsoft S3150 shared-IP block (2026-08-19)"
	}
	return "deployment-configured incident containment"
}

func parseInitialProviderDeliveryHolds(raw string) []string {
	seen := make(map[string]struct{})
	var providers []string
	for _, value := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		provider := strings.ToLower(strings.TrimSpace(value))
		if provider == "" {
			continue
		}
		if _, ok := seen[provider]; ok {
			continue
		}
		seen[provider] = struct{}{}
		providers = append(providers, provider)
	}
	return providers
}

// initializeProviderDeliveryHolds applies one-shot deployment containment and
// restores active-hold gauges from durable state. EnsureInitial is deliberately
// history-aware: after an operator releases a hold, a restart does not reopen
// it even if the deployment variable has not yet been removed.
func initializeProviderDeliveryHolds(ctx context.Context, store *relaystore.Store, metrics *relay.Metrics, raw string) error {
	for _, provider := range parseInitialProviderDeliveryHolds(raw) {
		hold, opened, err := store.EnsureInitialProviderDeliveryHold(ctx, provider, initialProviderHoldReason(provider))
		if err != nil {
			return fmt.Errorf("initialize %s hold: %w", provider, err)
		}
		log.Printf("delivery.provider_hold.initial: provider=%s hold_id=%d opened=%t active=%t", provider, hold.ID, opened, hold.Active)
	}
	holds, err := store.ListProviderDeliveryHolds(ctx, 500)
	if err != nil {
		return fmt.Errorf("list provider holds: %w", err)
	}
	for _, provider := range relaystore.SupportedProviderDeliveryHolds {
		metrics.ProviderHoldsActive.WithLabelValues(provider).Set(0)
	}
	for _, hold := range holds {
		if hold.Active {
			metrics.ProviderHoldsActive.WithLabelValues(hold.Provider).Set(1)
		}
	}
	return nil
}
