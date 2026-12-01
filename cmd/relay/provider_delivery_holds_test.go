// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestInitializeProviderDeliveryHoldsIsOneShot(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	metrics := relay.NewMetrics(prometheus.NewRegistry())

	if err := initializeProviderDeliveryHolds(context.Background(), store, metrics, " microsoft, microsoft "); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(metrics.ProviderHoldsActive.WithLabelValues("microsoft")); got != 1 {
		t.Fatalf("active gauge=%v, want 1", got)
	}
	holds, err := store.ListProviderDeliveryHolds(context.Background(), 10)
	if err != nil || len(holds) != 1 {
		t.Fatalf("holds=%+v err=%v", holds, err)
	}
	if holds[0].Reason != "Microsoft S3150 shared-IP block (2026-08-19)" {
		t.Fatalf("hold reason=%q, want incident-specific reason", holds[0].Reason)
	}
	if _, err := store.ReleaseProviderDeliveryHold(context.Background(), holds[0].ID, "test", "resolved"); err != nil {
		t.Fatal(err)
	}
	if err := initializeProviderDeliveryHolds(context.Background(), store, metrics, "microsoft"); err != nil {
		t.Fatal(err)
	}
	holds, err = store.ListProviderDeliveryHolds(context.Background(), 10)
	if err != nil || len(holds) != 1 || holds[0].Active {
		t.Fatalf("restart reopened hold: %+v err=%v", holds, err)
	}
	if got := testutil.ToFloat64(metrics.ProviderHoldsActive.WithLabelValues("microsoft")); got != 0 {
		t.Fatalf("released gauge=%v, want 0", got)
	}
}

func TestInitializeProviderDeliveryHoldsRejectsUnknownProvider(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	metrics := relay.NewMetrics(prometheus.NewRegistry())
	if err := initializeProviderDeliveryHolds(context.Background(), store, metrics, "unknown"); err == nil {
		t.Fatal("unknown deployment provider was accepted")
	}
}
