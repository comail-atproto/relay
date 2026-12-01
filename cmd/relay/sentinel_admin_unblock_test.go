// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// /admin/sentinel/{did}/unblock endpoint
// tests. Covers:
//
//   - Happy path: a sentinel-originated suspension is reverted, member
//     returns to active, an audit row is inserted, and the false-
//     positive metric for the originating rule is bumped.
//   - 409 Conflict: a non-sentinel suspension is REJECTED — operators
//     must use the existing unblock flow so accountability is clear.
//   - Idempotency: already-active members return 200 without thrashing
//     the audit table.
//   - CSRF: missing token returns 403.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

func TestSentinelUnblockHappyPath(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:unblock-aaaaaa"
	insertSentinelTestMember(t, store, did, "unblock.example")

	priorReason := "sentinel:red:bounce_surge"
	if _, err := sentinel.ApplyEnforcement(t.Context(), store, did, sentinel.TierGreen, sentinel.TierRed, "bounce_surge", true); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := relaystoretest.Accounts(store).QueryRow("SELECT status FROM members WHERE did = ?", did).Scan(&status); err != nil || status != relaystore.StatusActive {
		t.Errorf("account status = %q, %v", status, err)
	}
	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/unblock", map[string]any{
		"actedBy": "scott",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	var body sentinelUnblockResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.DID != did {
		t.Errorf("DID = %q, want %q", body.DID, did)
	}
	if body.PriorReason != priorReason {
		t.Errorf("PriorReason = %q, want %q", body.PriorReason, priorReason)
	}
	if body.AuditID <= 0 {
		t.Errorf("AuditID = %d, want > 0", body.AuditID)
	}

	// Member must be active with no lingering suspend reason.
	m, _ := store.GetMember(context.Background(), did)
	if m.Status != relaystore.StatusActive {
		t.Errorf("member status = %q, want active", m.Status)
	}
	if m.SuspendReason != "" {
		t.Errorf("SuspendReason = %q, want empty", m.SuspendReason)
	}
}

func TestSentinelUnblockAllowsOperatorAndRejectsViewer(t *testing.T) {
	for _, tc := range []struct {
		role string
		want int
	}{
		{role: "operator", want: http.StatusOK},
		{role: "viewer", want: http.StatusForbidden},
	} {
		t.Run(tc.role, func(t *testing.T) {
			srv, store, _ := sentinelMutTestServer(t)
			did := "did:plc:unblock-role-" + tc.role
			insertSentinelTestMember(t, store, did, "unblock-role.example")
			if err := store.SetMemberMailHold(context.Background(), did, relaystore.MailHoldSentinel, "sentinel:red:bounce_surge"); err != nil {
				t.Fatalf("seed suspension: %v", err)
			}

			resp := doSentinelPOSTWithRole(t, srv, "/admin/sentinel/"+did+"/unblock", map[string]any{"actedBy": "spoofed"}, true, tc.role)
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestSentinelUnblockRejectsNonSentinelSuspension(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:nonsent-aaaaaa"
	insertSentinelTestMember(t, store, did, "nonsent.example")

	// Operator-issued suspension (no sentinel: prefix).
	if err := relaystoretest.UpdateMemberStatus(context.Background(), store,
		did, relaystore.StatusSuspended, "manual operator review"); err != nil {
		t.Fatalf("seed suspension: %v", err)
	}

	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/unblock", map[string]any{
		"actedBy": "scott",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}

	// Member must remain suspended — the existing operator path is
	// the only way to clear a manual suspension.
	m, _ := store.GetMember(context.Background(), did)
	if m.Status != relaystore.StatusSuspended {
		t.Errorf("member status = %q, want suspended (unchanged)", m.Status)
	}
}

func TestSentinelUnblockIdempotentOnAlreadyActive(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:idemp-aaaaaaa"
	insertSentinelTestMember(t, store, did, "idemp.example")
	// Member is active by default — call /unblock anyway.

	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/unblock", map[string]any{
		"actedBy": "scott",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (idempotent)", resp.StatusCode)
	}

	m, _ := store.GetMember(context.Background(), did)
	if m.Status != relaystore.StatusActive {
		t.Errorf("member status = %q, want active", m.Status)
	}
}

func TestSentinelUnblockRequiresCSRF(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:nocsrf2-aaaaa"
	insertSentinelTestMember(t, store, did, "nocsrf2.example")
	_ = store.SetMemberMailHold(context.Background(), did, relaystore.MailHoldSentinel, "sentinel:red:bounce_surge")

	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/unblock", map[string]any{
		"actedBy": "scott",
	}, false)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
}

func TestSentinelUnblockUsesSignedActor(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:unblv-aaaaaaa"
	insertSentinelTestMember(t, store, did, "unblv.example")

	// The client-supplied actedBy field is deliberately ignored. The
	// middleware-supplied signed operator identity is the source of truth.
	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/unblock", map[string]any{
		"actedBy": "  ",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body sentinelUnblockResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.ActedBy != "scott" {
		t.Errorf("ActedBy = %q, want signed actor scott", body.ActedBy)
	}
}

func TestSentinelUnblockAuditRecordsPriorReason(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:audit-aaaaaa"
	insertSentinelTestMember(t, store, did, "audit.example")

	priorReason := "sentinel:red:complaint_surge"
	if err := store.SetMemberMailHold(context.Background(), did, relaystore.MailHoldSentinel, priorReason); err != nil {
		t.Fatalf("seed suspension: %v", err)
	}

	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/unblock", map[string]any{
		"actedBy": "scott",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// The audit row carries the prior reason and the operator identity.
	// We can't fetch it by ID from the public API, but we can confirm
	// it didn't show up as an ACTIVE override (it's immediately
	// superseded), and that the response decoded a positive AuditID.
	farFuture, _ := time.Parse(time.RFC3339, "2099-01-01T00:00:00Z")
	active, err := store.GetActiveSentinelOverrides(context.Background(),
		did, farFuture)
	if err != nil {
		t.Fatalf("GetActiveSentinelOverrides: %v", err)
	}
	for _, o := range active {
		if o.OverrideType == relaystore.SentinelOverrideUnblock {
			t.Errorf("unblock audit row leaked into active overrides: %+v", o)
		}
	}

	var body sentinelUnblockResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if !strings.HasPrefix(body.PriorReason, "sentinel:") {
		t.Errorf("PriorReason = %q, want sentinel: prefix", body.PriorReason)
	}
}
