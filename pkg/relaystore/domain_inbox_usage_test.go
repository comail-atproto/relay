// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestSharedInboxDomainPreservesBuildersSigning(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did = "did:plc:owner"
	const domain = "shared.test"
	insertTestMemberWithDomain(t, s, did, domain)
	if enabled, err := s.DomainUsedByInbox(ctx, did, domain); err != nil || enabled {
		t.Fatalf("new Builders domain: Inbox use = %t, err = %v", enabled, err)
	}
	for _, caller := range []string{"did:plc:OWNER", "did:plc:other"} {
		if err := s.SetDomainInboxUse(ctx, caller, domain, true); !errors.Is(err, ErrDomainNotFound) {
			t.Fatalf("foreign Inbox registration: %v", err)
		}
		if _, err := s.DomainUsedByInbox(ctx, caller, domain); !errors.Is(err, ErrDomainNotFound) {
			t.Fatalf("foreign Inbox lookup: %v", err)
		}
	}
	for range 2 {
		if err := s.SetDomainInboxUse(ctx, did, domain, true); err != nil {
			t.Fatal(err)
		}
	}
	if enabled, err := s.DomainUsedByInbox(ctx, did, domain); err != nil || !enabled {
		t.Fatalf("shared domain: Inbox use = %t, err = %v", enabled, err)
	}
	if err := s.DeleteMemberDomain(ctx, "did:plc:OWNER", domain); !errors.Is(err, ErrDomainNotFound) {
		t.Fatalf("foreign domain deletion: %v", err)
	}
	if err := s.DeleteMemberDomain(ctx, did, domain); !errors.Is(err, ErrDomainInboxActive) {
		t.Fatalf("shared domain deletion: %v", err)
	}
	if err := s.DeleteMember(ctx, did); err == nil {
		t.Fatal("Relay account deletion removed a signing domain Inbox still uses")
	}
	if err := s.DeleteMemberOwnership(ctx, did); err == nil {
		t.Fatal("ownership cleanup removed a signing domain Inbox still uses")
	}
	if err := s.SetDomainInboxUse(ctx, "did:plc:other", domain, false); !errors.Is(err, ErrDomainNotFound) {
		t.Fatalf("foreign Inbox removal: %v", err)
	}
	for range 2 {
		if err := s.SetDomainInboxUse(ctx, did, domain, false); err != nil {
			t.Fatal(err)
		}
	}
	if enabled, err := s.DomainUsedByInbox(ctx, did, domain); err != nil || enabled {
		t.Fatalf("after Inbox removal: Inbox use = %t, err = %v", enabled, err)
	}
	stored, err := s.GetMemberDomain(ctx, domain)
	if err != nil || stored == nil || stored.DID != did || stored.DKIMSelector != "sel1" ||
		!bytes.Equal(stored.DKIMRSAPriv, []byte("rsa")) || !bytes.Equal(stored.DKIMEdPriv, []byte("ed")) ||
		!bytes.Equal(stored.APIKeyHash, []byte("hash")) {
		t.Fatal("Inbox registration or removal changed the Builders signing domain")
	}
	if err := s.DeleteMemberDomain(ctx, did, domain); err != nil {
		t.Fatalf("remove Builders domain after Inbox detaches: %v", err)
	}
}

func TestAccountDeletionPreservesInboxDomains(t *testing.T) {
	for _, tc := range []struct {
		name   string
		delete func(*Store, context.Context, string) error
	}{
		{"admin", (*Store).DeleteMember},
		{"ownership", (*Store).DeleteMemberOwnership},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			ctx := t.Context()
			const did, domain = "did:plc:owner", "shared.test"
			insertTestMemberWithDomain(t, s, did, domain)
			if _, err := s.InsertMessage(ctx, &Message{MemberDID: did, FromAddr: "a@shared.test", ToAddr: "b@example.test", MessageID: "<message@shared.test>", Status: MsgSent}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.RecordSendTest(ctx, domain, "a@example.test", "<test@example.test>", time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := s.SetDomainInboxUse(ctx, did, domain, true); err != nil {
				t.Fatal(err)
			}
			if err := tc.delete(s, ctx, did); !errors.Is(err, ErrDomainInboxActive) {
				t.Fatalf("delete: %v", err)
			}
			member, err := s.GetMember(ctx, did)
			if err != nil || member == nil {
				t.Fatalf("member: %v %v", member, err)
			}
			stored, err := s.GetMemberDomain(ctx, domain)
			if err != nil || stored == nil || !bytes.Equal(stored.DKIMRSAPriv, []byte("rsa")) || !bytes.Equal(stored.DKIMEdPriv, []byte("ed")) {
				t.Fatalf("signing domain: %v %v", stored, err)
			}
			rows, err := s.ListSendTestResults(ctx, domain, 0)
			if err != nil || len(rows) != 1 {
				t.Fatalf("send history: %d %v", len(rows), err)
			}
			var messages int
			if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE member_did=?`, did).Scan(&messages); err != nil || messages != 1 {
				t.Fatalf("messages: %d %v", messages, err)
			}
		})
	}
}
