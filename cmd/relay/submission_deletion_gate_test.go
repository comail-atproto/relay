// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/emersion/go-smtp"
)

func TestSubmissionLookup_HealthyMember_StillSucceeds(t *testing.T) {
	rig := newSendAPITestRig(t)

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if mwd == nil {
		t.Fatal("Lookup returned nil for healthy member")
	}
	if mwd.DID != rig.did {
		t.Errorf("DID = %q, want %q", mwd.DID, rig.did)
	}
}

func TestLookupAccountClass_HealthyMemberUsesNarrowStatePath(t *testing.T) {
	rig := newSendAPITestRig(t)

	accountClass, err := rig.h.LookupAccountClass(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("LookupAccountClass: %v", err)
	}
	if accountClass != "standard" {
		t.Fatalf("account class = %q, want standard", accountClass)
	}
}

func TestLookupAccountClass_PendingDeletionPreservesPermanentDenial(t *testing.T) {
	rig := newSendAPITestRig(t)
	if _, err := relaystoretest.CreateDeletionRequest(t.Context(), rig.store, rig.did, "test", time.Now().UTC(), 14*24*time.Hour); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}

	_, err := rig.h.LookupAccountClass(t.Context(), rig.did)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) {
		t.Fatalf("LookupAccountClass error = %T %v, want *smtp.SMTPError", err, err)
	}
	if smtpErr.Code != 535 || smtpErr.Message != "account pending deletion" {
		t.Fatalf("LookupAccountClass error = %#v, want 535 account pending deletion", smtpErr)
	}
}

func TestSubmissionLookup_PendingDeletion_Rejects(t *testing.T) {
	rig := newSendAPITestRig(t)

	if _, err := relaystoretest.CreateDeletionRequest(t.Context(), rig.store, rig.did, "test", time.Now().UTC(), 14*24*time.Hour); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}

	_, err := rig.h.Lookup(t.Context(), rig.did)
	if err == nil {
		t.Fatal("Lookup succeeded — gate didn't fire")
	}
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) {
		t.Fatalf("Lookup returned %T, want *smtp.SMTPError", err)
	}
	if smtpErr.Code != 535 {
		t.Errorf("smtp code = %d, want 535", smtpErr.Code)
	}
	if smtpErr.EnhancedCode != (smtp.EnhancedCode{5, 7, 8}) {
		t.Errorf("enhanced code = %v, want {5,7,8}", smtpErr.EnhancedCode)
	}
	if smtpErr.Message != "account pending deletion" {
		t.Errorf("message = %q, want %q", smtpErr.Message, "account pending deletion")
	}
}

func TestSubmissionLookup_ReactivatedMember_Succeeds(t *testing.T) {
	rig := newSendAPITestRig(t)

	now := time.Now().UTC()
	if _, err := relaystoretest.CreateDeletionRequest(t.Context(), rig.store, rig.did, "test", now, 14*24*time.Hour); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}
	if err := relaystoretest.CancelDeletionRequest(t.Context(), rig.store, rig.did, now.Add(time.Hour)); err != nil {
		t.Fatalf("CancelDeletionRequest: %v", err)
	}

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup after reactivate: %v", err)
	}
	if mwd == nil {
		t.Fatal("Lookup returned nil after reactivate")
	}
}
