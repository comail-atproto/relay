// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestInboxDomainSigningKeysAreScopedAndIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	generated := 0
	generate := func() (DomainSigningKeys, error) {
		generated++
		return DomainSigningKeys{Selector: "selector", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
	}
	first, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "example.test", "claim", generate)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "example.test", "claim", generate)
	if err != nil || generated != 1 || again.Selector != first.Selector || string(again.RSA) != "rsa" {
		t.Fatalf("replay: %+v, generated=%d, err=%v", again, generated, err)
	}
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:other", "example.test", "claim", generate); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("other owner: %v", err)
	}
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "example.test", "other-claim", generate); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("other claim: %v", err)
	}
	if _, err := s.GetInboxDomainSigningKeys(ctx, "did:plc:other", "example.test", "claim"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("other owner read: %v", err)
	}
	if _, err := s.GetInboxDomainSigningKeys(ctx, "did:plc:owner", "example.test", "old-claim"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("stale claim read: %v", err)
	}
	if _, err := s.ProvisionDomain(ctx, "did:plc:other", "example.test", "legacy-claim", generate); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("legacy provisioning replaced Inbox keys: %v", err)
	}
	insertTestMemberWithDomain(t, s, "did:plc:legacy", "legacy.example")
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "legacy.example", "claim", generate); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("Inbox provisioning replaced legacy keys: %v", err)
	}
}

func TestInboxEnrollmentReusesBuildersKeys(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did, domain = "did:plc:owner", "shared.test"
	insertTestMemberWithDomain(t, s, did, domain)
	generate := func() (DomainSigningKeys, error) {
		t.Fatal("shared enrollment generated new keys")
		return DomainSigningKeys{}, nil
	}
	for range 2 {
		keys, err := s.ProvisionInboxDomain(ctx, did, domain, "claim", generate)
		if err != nil || keys.Selector != "sel1" || string(keys.RSA) != "rsa" {
			t.Fatalf("shared enrollment: %+v, %v", keys, err)
		}
	}
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:other", domain, "claim", generate); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("foreign enrollment: %v", err)
	}
	if _, err := s.GetInboxDomainSigningKeys(ctx, did, domain, "claim"); err != nil {
		t.Fatal(err)
	}
}

func TestSharedSigningRemovalOrders(t *testing.T) {
	for _, buildersFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(buildersFirst), func(t *testing.T) {
			s := testStore(t)
			ctx := t.Context()
			const did, domain = "did:plc:owner", "shared.test"
			insertTestMemberWithDomain(t, s, did, domain)
			keys, err := s.ProvisionInboxDomain(ctx, did, domain, "claim", func() (DomainSigningKeys, error) { t.Fatal("replaced Builders keys"); return DomainSigningKeys{}, nil })
			if err != nil {
				t.Fatal(err)
			}
			cleanup := AccountCleanup{OperationID: "remove", Kind: "domain", Domains: []AccountCleanupDomain{{Domain: domain}}}
			if buildersFirst {
				if err := s.CleanupAccountMail(ctx, did, cleanup, "", nil); !errors.Is(err, ErrDomainInboxActive) {
					t.Fatalf("Builders removal: %v", err)
				}
			}
			for _, kind := range []string{"delete", "gdpr"} {
				if err := s.CleanupAccountMail(ctx, did, AccountCleanup{OperationID: kind, Kind: kind}, "", nil); !errors.Is(err, ErrDomainInboxActive) {
					t.Fatalf("account erasure %s: %v", kind, err)
				}
			}
			for range 2 {
				if err := s.ReleaseInboxDomain(ctx, did, domain, "claim"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.GetInboxDomainSigningKeys(ctx, did, domain, "claim"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("detached Inbox keys: %v", err)
			}
			builders, err := s.GetOwnedMemberDomain(ctx, did, domain)
			if err != nil || builders == nil || !bytes.Equal(builders.DKIMRSAPriv, keys.RSA) {
				t.Fatalf("Builders keys lost: %v", err)
			}
			if err := s.DeleteMemberDomain(ctx, did, domain); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBuildersEnrollmentReusesInboxKeys(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	const did, domain = "did:plc:sharedfirstaaaaaaaaaaaa", "shared.test"
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	inbox, err := s.ProvisionInboxDomain(ctx, did, domain, "claim", func() (DomainSigningKeys, error) {
		return DomainSigningKeys{Selector: "inboxsel", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	token := "builders-token"
	digest := sha256.Sum256([]byte(token))
	claim := hex.EncodeToString(digest[:])
	if _, err := s.accountFixture().ExecContext(ctx, `INSERT INTO pending_enrollments(token,did,domain,created_at,expires_at) VALUES(?,?,?,?,?)`,
		token, did, domain, formatTime(time.Now()), formatTime(time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	builders, err := s.ProvisionDomain(ctx, did, domain, claim, func() (DomainSigningKeys, error) {
		t.Fatal("Builders replaced the shared Inbox keys")
		return DomainSigningKeys{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if builders.Selector != inbox.Selector || !bytes.Equal(builders.RSA, inbox.RSA) || !bytes.Equal(builders.Ed, inbox.Ed) {
		t.Fatalf("Builders keys %+v differ from Inbox %+v", builders, inbox)
	}
	var ownership, inboxClaim string
	if err := s.db.QueryRowContext(ctx, `SELECT ownership_id,inbox_claim_id FROM domain_mail_state WHERE domain=?`, domain).Scan(&ownership, &inboxClaim); err != nil || ownership != claim || inboxClaim != "claim" {
		t.Fatalf("shared ownership = %q %q, %v; want the Builders claim with the Inbox claim intact", ownership, inboxClaim, err)
	}
	if keys, err := s.GetInboxDomainSigningKeys(ctx, did, domain, "claim"); err != nil || !bytes.Equal(keys.RSA, inbox.RSA) {
		t.Fatalf("Inbox keys after Builders enrollment: %+v %v", keys, err)
	}
	// Accounts commits the Builders enrollment after Relay returns. Both
	// products must resolve the same row without another ProvisionDomain call.
	if _, err := s.accountFixture().ExecContext(ctx, `INSERT INTO member_domains
		(domain,did,api_key_hash,dkim_rsa_privkey,dkim_ed_privkey,dkim_selector,created_at,ownership_id)
		VALUES(?,?,?,x'',x'',?,?,?)`, domain, did, []byte("hash"), "builderssel", formatTime(time.Now()), claim); err != nil {
		t.Fatal(err)
	}
	if got, err := s.InboxDomainClaim(ctx, did, domain); err != nil || got != "claim" {
		t.Fatalf("Inbox claim after commit = %q, %v", got, err)
	}
	if keys, err := s.GetInboxDomainSigningKeys(ctx, did, domain, "claim"); err != nil || !bytes.Equal(keys.RSA, inbox.RSA) {
		t.Fatalf("Inbox keys after commit: %+v %v", keys, err)
	}
	if builders, err := s.GetOwnedMemberDomain(ctx, did, domain); err != nil || builders == nil || !bytes.Equal(builders.DKIMRSAPriv, inbox.RSA) {
		t.Fatalf("Builders keys after commit: %+v %v", builders, err)
	}
	if err := s.ReleaseInboxDomain(ctx, did, domain, "claim"); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT ownership_id,inbox_claim_id FROM domain_mail_state WHERE domain=?`, domain).Scan(&ownership, &inboxClaim); err != nil || ownership != claim || inboxClaim != "" {
		t.Fatalf("released ownership = %q %q, %v; want the Builders claim", ownership, inboxClaim, err)
	}
	if builders, err := s.GetOwnedMemberDomain(ctx, did, domain); err != nil || builders == nil || !bytes.Equal(builders.DKIMRSAPriv, inbox.RSA) {
		t.Fatalf("Builders keys after Inbox release: %+v %v", builders, err)
	}
}

func TestAbandonedBuildersEnrollmentKeepsInboxSigning(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	const did, domain = "did:plc:abandonedsigningaaaaaaa", "shared.test"
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	inbox, err := s.ProvisionInboxDomain(ctx, did, domain, "inbox-claim", func() (DomainSigningKeys, error) {
		return DomainSigningKeys{Selector: "inboxsel", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(token string) string {
		t.Helper()
		digest := sha256.Sum256([]byte(token))
		claim := hex.EncodeToString(digest[:])
		if _, err := s.accountFixture().ExecContext(ctx, `DELETE FROM pending_enrollments WHERE domain=?`, domain); err != nil {
			t.Fatal(err)
		}
		if _, err := s.accountFixture().ExecContext(ctx, `INSERT INTO pending_enrollments(token,did,domain,created_at,expires_at) VALUES(?,?,?,?,?)`,
			token, did, domain, formatTime(time.Now()), formatTime(time.Now().Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		return claim
	}
	noGenerate := func() (DomainSigningKeys, error) {
		t.Fatal("abandoned Builders enrollment replaced the Inbox keys")
		return DomainSigningKeys{}, nil
	}
	if _, err := s.ProvisionDomain(ctx, did, domain, enroll("builders-one"), noGenerate); err != nil {
		t.Fatal(err)
	}
	// Accounts never commits the first Builders enrollment. Inbox must keep
	// sending and re-provisioning the claim it already holds.
	if got, err := s.InboxDomainClaim(ctx, did, domain); err != nil || got != "inbox-claim" {
		t.Fatalf("Inbox claim during abandoned enrollment = %q, %v", got, err)
	}
	if again, err := s.ProvisionInboxDomain(ctx, did, domain, "inbox-claim", noGenerate); err != nil || !bytes.Equal(again.RSA, inbox.RSA) {
		t.Fatalf("Inbox re-provision during abandoned enrollment: %+v %v", again, err)
	}
	// The owner retries with a new token. The keys must not rotate.
	second := enroll("builders-two")
	keys, err := s.ProvisionDomain(ctx, did, domain, second, noGenerate)
	if err != nil {
		t.Fatal(err)
	}
	if keys.Selector != inbox.Selector || !bytes.Equal(keys.RSA, inbox.RSA) || !bytes.Equal(keys.Ed, inbox.Ed) {
		t.Fatalf("retry keys %+v differ from Inbox %+v", keys, inbox)
	}
	var ownership, claim string
	if err := s.db.QueryRowContext(ctx, `SELECT ownership_id,inbox_claim_id FROM domain_mail_state WHERE domain=?`, domain).Scan(&ownership, &claim); err != nil || ownership != second || claim != "inbox-claim" {
		t.Fatalf("row after abandoned retry = %q %q, %v; want the retried Builders claim with the Inbox claim", ownership, claim, err)
	}
	// Expire the abandoned pending claim; release then removes the row cleanly.
	if _, err := s.accountFixture().ExecContext(ctx, `DELETE FROM pending_enrollments WHERE domain=?`, domain); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseInboxDomain(ctx, did, domain, "inbox-claim"); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM domain_mail_state WHERE domain=?`, domain).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("released row count = %d, %v; want the uncommitted Builders row removed", rows, err)
	}
	if _, err := s.ProvisionInboxDomain(ctx, did, domain, "next-claim", func() (DomainSigningKeys, error) {
		return DomainSigningKeys{Selector: "next", RSA: []byte("next-rsa"), Ed: []byte("next-ed")}, nil
	}); err != nil {
		t.Fatalf("Inbox re-enrollment after release: %v", err)
	}
}

func TestInboxReleaseDropsRowForDeletingBuildersEnrollment(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	const did, domain = "did:plc:deletingsharedaaaaaaaa", "shared.test"
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ProvisionInboxDomain(ctx, did, domain, "inbox-claim", func() (DomainSigningKeys, error) {
		return DomainSigningKeys{Selector: "inboxsel", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.accountFixture().ExecContext(ctx, `INSERT INTO member_domains
		(domain,did,api_key_hash,dkim_rsa_privkey,dkim_ed_privkey,dkim_selector,created_at,ownership_id,deletion_operation_id)
		VALUES(?,?,?,x'',x'',?,?,?,?)`, domain, did, []byte("hash"), "builderssel", formatTime(time.Now()), "builders-claim", "remove"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseInboxDomain(ctx, did, domain, "inbox-claim"); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM domain_mail_state WHERE domain=?`, domain).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("released row count = %d, %v; want the deleting Builders row dropped", rows, err)
	}
}

func TestInboxReleaseKeepsKeysForPendingBuildersEnrollment(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	const did, domain = "did:plc:pendingreleaseaaaaaaaa", "shared.test"
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	inbox, err := s.ProvisionInboxDomain(ctx, did, domain, "inbox-claim", func() (DomainSigningKeys, error) {
		return DomainSigningKeys{Selector: "inboxsel", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	token := "builders-token"
	digest := sha256.Sum256([]byte(token))
	claim := hex.EncodeToString(digest[:])
	if _, err := s.accountFixture().ExecContext(ctx, `INSERT INTO pending_enrollments(token,did,domain,created_at,expires_at) VALUES(?,?,?,?,?)`,
		token, did, domain, formatTime(time.Now()), formatTime(time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ProvisionDomain(ctx, did, domain, claim, func() (DomainSigningKeys, error) {
		t.Fatal("replaced Inbox keys")
		return DomainSigningKeys{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseInboxDomain(ctx, did, domain, "inbox-claim"); err != nil {
		t.Fatal(err)
	}
	var ownership, inboxClaim string
	if err := s.db.QueryRowContext(ctx, `SELECT ownership_id,inbox_claim_id FROM domain_mail_state WHERE domain=?`, domain).Scan(&ownership, &inboxClaim); err != nil || ownership != claim || inboxClaim != "" {
		t.Fatalf("released row = %q %q, %v; want the pending Builders claim kept", ownership, inboxClaim, err)
	}
	// The in-flight Accounts commit lands and Builders resolves the same keys.
	if _, err := s.accountFixture().ExecContext(ctx, `INSERT INTO member_domains
		(domain,did,api_key_hash,dkim_rsa_privkey,dkim_ed_privkey,dkim_selector,created_at,ownership_id)
		VALUES(?,?,?,x'',x'',?,?,?)`, domain, did, []byte("hash"), "builderssel", formatTime(time.Now()), claim); err != nil {
		t.Fatal(err)
	}
	if builders, err := s.GetOwnedMemberDomain(ctx, did, domain); err != nil || builders == nil || !bytes.Equal(builders.DKIMRSAPriv, inbox.RSA) {
		t.Fatalf("Builders keys after pending commit: %+v %v", builders, err)
	}
}

func TestInboxReleaseHandsSharedKeysToBuilders(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	const did, domain = "did:plc:sharedreleaseaaaaaaaaaa", "shared.test"
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	inbox, err := s.ProvisionInboxDomain(ctx, did, domain, "claim", func() (DomainSigningKeys, error) {
		return DomainSigningKeys{Selector: "inboxsel", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Builders enrolled while the signing row still belonged to the Inbox
	// claim, as an older Relay left it.
	if _, err := s.accountFixture().ExecContext(ctx, `INSERT INTO member_domains
		(domain,did,api_key_hash,dkim_rsa_privkey,dkim_ed_privkey,dkim_selector,created_at,ownership_id)
		VALUES(?,?,?,x'',x'',?,?,?)`, domain, did, []byte("hash"), "builderssel", formatTime(time.Now()), "builders-claim"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseInboxDomain(ctx, did, domain, "claim"); err != nil {
		t.Fatal(err)
	}
	var ownership, inboxClaim string
	if err := s.db.QueryRowContext(ctx, `SELECT ownership_id,inbox_claim_id FROM domain_mail_state WHERE domain=?`, domain).Scan(&ownership, &inboxClaim); err != nil || ownership != "builders-claim" || inboxClaim != "" {
		t.Fatalf("released shared row = %q %q, %v; want the Builders claim", ownership, inboxClaim, err)
	}
	builders, err := s.GetOwnedMemberDomain(ctx, did, domain)
	if err != nil || builders == nil || !bytes.Equal(builders.DKIMRSAPriv, inbox.RSA) {
		t.Fatalf("Builders keys lost: %+v %v", builders, err)
	}
}

func TestInboxReleaseKeepsLaterClaim(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	generate := func() (DomainSigningKeys, error) {
		return DomainSigningKeys{Selector: "one", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
	}
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "only.test", "old", generate); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseInboxDomain(ctx, "did:plc:other", "only.test", "old"); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("foreign release: %v", err)
	}
	if err := s.ReleaseInboxDomain(ctx, "did:plc:owner", "only.test", "old"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "only.test", "new", generate); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseInboxDomain(ctx, "did:plc:owner", "only.test", "old"); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("stale release: %v", err)
	}
	if _, err := s.GetInboxDomainSigningKeys(ctx, "did:plc:owner", "only.test", "new"); err != nil {
		t.Fatal(err)
	}
}

func TestInboxEnrollmentStopsDuringAccountErasure(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	insertTestMemberWithDomain(t, s, "did:plc:owner", "shared.test")
	if _, err := s.accountFixture().Exec(`UPDATE members SET deletion_operation_id='erase' WHERE did='did:plc:owner'`); err != nil {
		t.Fatal(err)
	}
	_, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "shared.test", "claim", func() (DomainSigningKeys, error) { t.Fatal("generated keys"); return DomainSigningKeys{}, nil })
	if !errors.Is(err, ErrAccountDeleting) {
		t.Fatalf("enrollment during erasure: %v", err)
	}
}

func TestInboxClaimsUpgradePreservesKeys(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	if _, err := s.db.Exec(`ALTER TABLE domain_mail_state DROP COLUMN inbox_claim_id;
 INSERT INTO domain_mail_state(domain,member_did,ownership_id,selector,dkim_rsa_privkey,dkim_ed_privkey) VALUES('only.test','did:plc:owner','inbox:claim','kept',X'01',X'02')`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.migrate(); err != nil {
			t.Fatal(err)
		}
	}
	if version, err := s.SchemaVersion(); err != nil || version != 26 {
		t.Fatalf("backfilled claim schema = %d, %v; want 26", version, err)
	}
	keys, err := s.GetInboxDomainSigningKeys(ctx, "did:plc:owner", "only.test", "claim")
	if err != nil || keys.Selector != "kept" || !bytes.Equal(keys.RSA, []byte{1}) {
		t.Fatalf("upgraded keys: %+v %v", keys, err)
	}
}

func TestInboxClaimStopsAfterBuildersOwnershipChanges(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	insertTestMemberWithDomain(t, s, "did:plc:owner", "shared.test")
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "shared.test", "claim", func() (DomainSigningKeys, error) { t.Fatal("generated shared keys"); return DomainSigningKeys{}, nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:other", Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.accountFixture().Exec(`UPDATE member_domains SET did='did:plc:other' WHERE domain='shared.test'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InboxDomainClaim(ctx, "did:plc:owner", "shared.test"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("claim after ownership changed: %v", err)
	}
}

func TestInboxDomainStartsOwnWarmingClock(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	before := time.Now().UTC().Truncate(time.Second)
	_, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "new.test", "claim", func() (DomainSigningKeys, error) {
		return DomainSigningKeys{Selector: "new", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, start, err := s.GetDomainWarmingState(ctx, "did:plc:owner", "new.test")
	if err != nil || start.Before(before) || start.After(time.Now()) {
		t.Fatalf("new domain warming start: %v %v", start, err)
	}
}
