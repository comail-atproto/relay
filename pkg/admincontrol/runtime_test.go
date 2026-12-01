// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

func TestRuntimeDoesNotCreateMissingWorkers(t *testing.T) {
	runtime := NewRuntime(RuntimeOptions{})
	status, err := runtime.WarmupStatus(context.Background())
	if err != nil || status.SenderEnabled || status.SchedulerEnabled {
		t.Fatalf("disabled worker became active: %+v %v", status, err)
	}
	if err := runtime.SetWarmupPaused(context.Background(), false); !errors.Is(err, appcontrol.ErrUnsupported) {
		t.Fatalf("missing scheduler=%v", err)
	}
	if _, err := runtime.SendOperatorBatch(context.Background()); !errors.Is(err, appcontrol.ErrUnsupported) {
		t.Fatalf("missing sender=%v", err)
	}
}

func TestSentinelUnblockRefusesOtherSuspensions(t *testing.T) {
	store := relaystoretest.New(t)
	ctx := context.Background()
	did := "did:plc:held"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusSuspended, SuspendReason: "operator:hold", CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	runtime := NewRuntime(RuntimeOptions{Store: store})
	if _, err := runtime.UnblockSentinel(ctx, did, "did:plc:reviewer"); !errors.Is(err, appcontrol.ErrConflict) {
		t.Fatalf("foreign suspension=%v", err)
	}
	member, err := store.GetMember(ctx, did)
	if err != nil || member.Status != relaystore.StatusSuspended {
		t.Fatalf("foreign hold changed: %+v %v", member, err)
	}
	if _, err := sentinel.ApplyEnforcement(ctx, store, did, sentinel.TierGreen, sentinel.TierRed, "bounce_surge", true); err != nil {
		t.Fatal(err)
	}
	result, err := runtime.UnblockSentinel(ctx, did, "did:plc:reviewer")
	if err != nil || result.AuditID == 0 || result.ActedBy != "did:plc:reviewer" {
		t.Fatalf("sentinel unblock=%+v %v", result, err)
	}
	member, err = store.GetMember(ctx, did)
	if err != nil || member.Status != relaystore.StatusSuspended || member.SuspendReason != "operator:hold" {
		t.Fatalf("operator suspension changed: %+v %v", member, err)
	}
	again, err := runtime.UnblockSentinel(ctx, did, "did:plc:reviewer")
	if !errors.Is(err, appcontrol.ErrConflict) || again.AuditID != 0 {
		t.Fatalf("remaining operator suspension=%+v %v", again, err)
	}
}

func TestWarmupStatusRetainsAuthorityDomainsWithoutSharingSlice(t *testing.T) {
	runtime := NewRuntime(RuntimeOptions{WarmupDomains: []string{"owned.example"}})
	status, err := runtime.WarmupStatus(t.Context())
	if err != nil || len(status.OwnedDomains) != 1 {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	status.OwnedDomains[0] = "changed.example"
	again, err := runtime.WarmupStatus(t.Context())
	if err != nil || again.OwnedDomains[0] != "owned.example" {
		t.Fatal("caller changed relay warmup scope")
	}
}
