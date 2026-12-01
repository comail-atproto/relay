// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystoretest

import (
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// ActiveMember inserts an active member with the default tier limits.
func ActiveMember(t testing.TB, store *relaystore.Store, did string) *relaystore.Member {
	t.Helper()
	return MemberWithLimits(t, store, did, relaystore.DefaultHourlyLimit, relaystore.DefaultDailyLimit)
}

// MemberWithLimits inserts the exact account ceilings, including zero.
func MemberWithLimits(t testing.TB, store *relaystore.Store, did string, hourly, daily int) *relaystore.Member {
	t.Helper()
	return insertMember(t, store, &relaystore.Member{
		DID:         did,
		Status:      relaystore.StatusActive,
		HourlyLimit: hourly,
		DailyLimit:  daily,
	})
}

// Domain seeds an owned domain with opaque test key bytes, not usable DKIM keys.
func Domain(t testing.TB, store *relaystore.Store, did, domain string) *relaystore.MemberDomain {
	t.Helper()
	return insertDomain(t, store, &relaystore.MemberDomain{
		Domain:       domain,
		DID:          did,
		APIKeyHash:   []byte("seed-api-key-hash"),
		DKIMRSAPriv:  []byte("seed-rsa-key"),
		DKIMEdPriv:   []byte("seed-ed-key"),
		DKIMSelector: "atmos1",
	})
}

// MemberWithDomain inserts an active member plus one owned domain, the shape
// most scoped (did, domain) endpoints need.
func MemberWithDomain(t testing.TB, store *relaystore.Store, did, domain string) (*relaystore.Member, *relaystore.MemberDomain) {
	t.Helper()
	m := ActiveMember(t, store, did)
	return m, Domain(t, store, did, domain)
}

func insertMember(t testing.TB, store *relaystore.Store, m *relaystore.Member) *relaystore.Member {
	t.Helper()
	now := time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	if m.UpdatedAt.IsZero() {
		m.UpdatedAt = now
	}
	if err := InsertMember(t.Context(), store, m); err != nil {
		t.Fatalf("InsertMember %s: %v", m.DID, err)
	}
	return m
}

func insertDomain(t testing.TB, store *relaystore.Store, d *relaystore.MemberDomain) *relaystore.MemberDomain {
	t.Helper()
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	if err := InsertMemberDomain(t.Context(), store, d); err != nil {
		t.Fatalf("InsertMemberDomain %s: %v", d.Domain, err)
	}
	return d
}
