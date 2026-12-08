// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/webhooks"
)

func TestPDSSendingAllowance(t *testing.T) {
	for _, tc := range []struct {
		name                                       string
		used                                       int
		age, warmingAge                            time.Duration
		plan                                       string
		hourly, daily, remainingHour, remainingDay int
	}{
		{name: "fresh", hourly: 20, daily: 100, remainingHour: 20, remainingDay: 100},
		{name: "three recipients", used: 3, hourly: 20, daily: 100, remainingHour: 17, remainingDay: 97},
		{name: "hour exhausted", used: 20, hourly: 20, daily: 100, remainingHour: 0, remainingDay: 80},
		{name: "day exhausted", used: 100, hourly: 20, daily: 100, remainingHour: 0, remainingDay: 0},
		{name: "hour rollover", used: 3, age: time.Hour, hourly: 20, daily: 100, remainingHour: 20, remainingDay: 97},
		{name: "day rollover", used: 3, age: 24 * time.Hour, hourly: 20, daily: 100, remainingHour: 20, remainingDay: 100},
		{name: "ramping", warmingAge: 8 * 24 * time.Hour, hourly: 50, daily: 300, remainingHour: 50, remainingDay: 300},
		{name: "pro", used: 3, plan: "pro", hourly: 600000, daily: 14400000, remainingHour: 599997, remainingDay: 14399997},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInboxWarmingTestRig(t)
			const actor = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
			at := time.Now().UTC()
			var firstSeen time.Time
			if tc.warmingAge > 0 {
				if _, err := rig.store.InboxDeliverySender(t.Context(), actor); err != nil {
					t.Fatal(err)
				}
				firstSeen = at.Add(-tc.warmingAge)
				if _, err := rig.store.SQLDB().ExecContext(t.Context(), "UPDATE delivery_senders SET inbox_first_seen=? WHERE did=?", firstSeen.Format(time.RFC3339Nano), actor); err != nil {
					t.Fatal(err)
				}
			}
			seedAt := at.Add(-tc.age)
			remainingDay := tc.remainingDay
			if tc.age == time.Hour && at.Hour() == 0 {
				remainingDay = tc.daily
			}
			if tc.used > 0 {
				recipients := make([]string, tc.used)
				for i := range recipients {
					recipients[i] = fmt.Sprintf("friend%d@example.test", i)
				}
				if _, err := rig.store.PreparePDSAccounting(t.Context(), actor, "op", 1, recipients); err != nil {
					t.Fatal(err)
				}
				if _, err := rig.store.RecordInboxPDSSendRates(t.Context(), actor, "op", recipients, 1000, 1000, 1000, 1000, seedAt); err != nil {
					t.Fatal(err)
				}
			}
			// Builders use and another mailbox must not reduce this mailbox's allowance.
			for _, counter := range []string{actor, relaystore.InboxRateCounterKey(rig.did)} {
				if err := rig.store.CheckAndIncrementSendRates(t.Context(), counter, "comail.at", 7, 1000, 1000, 1000, 1000, at); err != nil {
					t.Fatal(err)
				}
			}
			key := rig.withServiceAuth(t)
			rig.h.pdsInboxIssuer = xrpcTestAppDID
			host := &fakePDSAttemptHost{}
			rig.h.pdsHost = host
			mux := buildInfraMux((*relay.Unsubscriber)(nil), rig.h, http.NotFoundHandler(), nil)
			for read := range 2 {
				claims := xrpcClaims(fmt.Sprintf("allowance-%d", read))
				claims["lxm"] = "email.atmos.pdsSendingAllowance"
				req := httptest.NewRequest("POST", "/internal/pds-submission/allowance", strings.NewReader(`{"actorDid":"`+actor+`","sender":"alice@comail.at"}`))
				req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
				req.Header.Set("X-Comail-Inbox-Mailbox", "alice@comail.at")
				if tc.plan != "" {
					req.Header.Set("X-Comail-Inbox-Plan", tc.plan)
				}
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
				}
				var response struct {
					ActorDID      string `json:"actorDid"`
					Sender        string `json:"sender"`
					Hourly, Daily struct {
						Limit     int       `json:"limit"`
						Remaining int       `json:"remaining"`
						ResetAt   time.Time `json:"resetAt"`
					}
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				if response.ActorDID != actor || response.Sender != "alice@comail.at" || response.Hourly.Limit != tc.hourly || response.Daily.Limit != tc.daily || response.Hourly.Remaining != tc.remainingHour || response.Daily.Remaining != remainingDay {
					t.Fatalf("allowance=%s", rec.Body.String())
				}
				if !response.Hourly.ResetAt.Equal(at.Truncate(time.Hour).Add(time.Hour)) || !response.Daily.ResetAt.Equal(at.Truncate(24*time.Hour).Add(24*time.Hour)) || rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("reset or cache headers: %s", rec.Body.String())
				}
			}
			first, err := rig.store.InboxDeliverySenderAge(t.Context(), actor)
			if firstSeen.IsZero() && !errors.Is(err, sql.ErrNoRows) || !firstSeen.IsZero() && (err != nil || !first.Equal(firstSeen)) {
				t.Fatalf("read changed the first-send time: first=%s err=%v", first, err)
			}
			if host.claims != 0 {
				t.Fatal("read claimed a PDS submission")
			}
			var proofs int
			if err := rig.store.SQLDB().QueryRowContext(t.Context(), "SELECT count(*) FROM pds_submission_accounting WHERE member_did=?", actor).Scan(&proofs); err != nil || proofs != tc.used {
				t.Fatalf("read changed replay accounting: %d %v", proofs, err)
			}
		})
	}
}

func TestPDSSendingAllowanceRejectsInvalidRequests(t *testing.T) {
	for _, tc := range []struct {
		name, method, issuer, lxm, body string
		status                          int
	}{
		{"unknown member", "POST", xrpcTestAppDID, "email.atmos.pdsSendingAllowance", `{"actorDid":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","sender":"alice@example.test"}`, http.StatusForbidden},
		{"missing token", "POST", xrpcTestAppDID, "email.atmos.pdsSendingAllowance", `{}`, http.StatusUnauthorized},
		{"invalid token", "POST", xrpcTestAppDID, "email.atmos.pdsSendingAllowance", `{}`, http.StatusUnauthorized},
		{"wrong token", "POST", xrpcTestAppDID, pdsSubmissionMethod, `{"actorDid":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","sender":"alice@example.test"}`, http.StatusUnauthorized},
		{"wrong issuer", "POST", "did:web:wrong.example", "email.atmos.pdsSendingAllowance", `{}`, http.StatusUnauthorized},
		{"invalid did", "POST", xrpcTestAppDID, "email.atmos.pdsSendingAllowance", `{"actorDid":"invalid","sender":"alice@example.test"}`, http.StatusBadRequest},
		{"wrong method", "GET", xrpcTestAppDID, "email.atmos.pdsSendingAllowance", `{}`, http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			key := rig.withServiceAuth(t)
			rig.h.pdsInboxIssuer = xrpcTestAppDID
			rig.h.pdsHost = &fakePDSAttemptHost{}
			claims := xrpcClaims("allowance-invalid")
			claims["iss"], claims["lxm"] = tc.issuer, tc.lxm
			req := httptest.NewRequest(tc.method, "/internal/pds-submission/allowance", strings.NewReader(tc.body))
			if tc.name != "missing token" {
				req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
			}
			if tc.name == "invalid token" {
				req.Header.Set("Authorization", "Bearer invalid")
			}
			rec := httptest.NewRecorder()
			buildInfraMux((*relay.Unsubscriber)(nil), rig.h, http.NotFoundHandler(), nil).ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.status, rec.Body.String())
			}
		})
	}
}

func TestPDSRequestsRejectWrongIssuerWithoutConsumingToken(t *testing.T) {
	for _, tc := range []struct {
		path, method string
	}{
		{"/internal/pds-submission", pdsSubmissionMethod},
		{"/internal/pds-submission/capabilities", pdsCapabilitiesMethod},
		{"/internal/pds-submission/allowance", pdsAllowanceMethod},
	} {
		t.Run(tc.method, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			key := rig.withServiceAuth(t)
			rig.h.pdsInboxIssuer = "did:web:inbox.example.test"
			rig.h.pdsHost = &fakePDSAttemptHost{}
			claims := xrpcClaims("wrong-issuer")
			claims["lxm"] = tc.method
			token := mintXRPCToken(t, key, claims)
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("X-Comail-Inbox-Mailbox", "alice@comail.at")
			req.Header.Set("X-Comail-Inbox-Plan", "pro")
			rec := httptest.NewRecorder()
			buildInfraMux((*relay.Unsubscriber)(nil), rig.h, http.NotFoundHandler(), nil).ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			var rows int
			if err := rig.store.SQLDB().QueryRowContext(t.Context(), "SELECT count(*) FROM consumed_console_tickets WHERE jti GLOB 'service-auth:*'").Scan(&rows); err != nil || rows != 0 {
				t.Fatalf("rejected issuer wrote replay state: rows=%d err=%v", rows, err)
			}
			// The fixture issuer resolves, and its signature and claims are valid.
			if _, err := rig.h.serviceAuth.Verify(t.Context(), token, tc.method); err != nil {
				t.Fatalf("valid wrong-issuer token was consumed: %v", err)
			}
		})
	}
}

func TestPDSSendingAllowanceRejectsMemberAndMailboxSubstitution(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mailboxes   []string
		memberToken bool
		status      int
	}{
		{"matching mailbox", []string{"alice@comail.at"}, false, http.StatusOK},
		{"another mailbox", []string{"bob@comail.at"}, false, http.StatusForbidden},
		{"duplicate mailbox", []string{"alice@comail.at", "bob@comail.at"}, false, http.StatusForbidden},
		{"member token for another actor", []string{"alice@comail.at"}, true, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInboxWarmingTestRig(t)
			const actor = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
			if err := rig.store.CheckAndIncrementSendRates(t.Context(), relaystore.InboxRateCounterKey(actor), "comail.at", 3, 1000, 1000, 1000, 1000, time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := rig.store.CheckAndIncrementSendRates(t.Context(), relaystore.InboxRateCounterKey(rig.did), "comail.at", 7, 1000, 1000, 1000, 1000, time.Now()); err != nil {
				t.Fatal(err)
			}
			key := rig.withServiceAuth(t)
			rig.h.pdsInboxIssuer = xrpcTestAppDID
			if tc.memberToken {
				rig.h.pdsInboxIssuer = "did:web:inbox.example.test"
			}
			rig.h.pdsHost = &fakePDSAttemptHost{}
			claims := xrpcClaims("allowance-mailbox")
			claims["lxm"] = pdsAllowanceMethod
			req := httptest.NewRequest(http.MethodPost, "/internal/pds-submission/allowance", strings.NewReader(`{"actorDid":"`+actor+`","sender":"alice@comail.at"}`))
			req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
			for _, mailbox := range tc.mailboxes {
				req.Header.Add("X-Comail-Inbox-Mailbox", mailbox)
			}
			rec := httptest.NewRecorder()
			rig.h.HandlePDSSendingAllowance(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.status, rec.Body.String())
			}
			if rec.Code == http.StatusOK {
				var response struct {
					ActorDID string `json:"actorDid"`
					Hourly   struct {
						Remaining int `json:"remaining"`
					} `json:"hourly"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				if response.ActorDID != actor || response.Hourly.Remaining != 17 {
					t.Fatalf("read another member's allowance: %s", rec.Body.String())
				}
			}
		})
	}
}

func TestPDSSendingAllowanceAliasDoesNotRegisterSender(t *testing.T) {
	rig := newInboxAliasRig(t)
	rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("allow"))
	rig.h.inboxDomainSigning = startInboxSigningAuthority(t, allowInboxDomainSigning)
	const domain = "inbox-only.example.test"
	provisionInboxSigningTestDomain(t, rig, aliasTestActor, domain, "claim", "inboxone")
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	rig.h.pdsHost = &fakePDSAttemptHost{}
	claims := xrpcClaims("allowance-alias")
	claims["lxm"] = "email.atmos.pdsSendingAllowance"
	req := httptest.NewRequest("POST", "/internal/pds-submission/allowance", strings.NewReader(fmt.Sprintf(`{"actorDid":%q,"sender":%q}`, aliasTestActor, "member@"+domain)))
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	req.Header.Set("X-Comail-Inbox-Mailbox", "carol@comail.at")
	rec := httptest.NewRecorder()
	rig.h.HandlePDSSendingAllowance(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := rig.store.InboxDeliverySenderAge(t.Context(), aliasTestActor); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("read registered an alias sender: %v", err)
	}
}

func TestPDSSendingAllowanceCombinesMemberAndDomainBudgets(t *testing.T) {
	for _, tc := range []struct {
		name          string
		other         int
		remainingHour int
	}{
		{"domain budget", 0, 37},
		{"member budget", 95, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			rig.h.warmingCfg = relay.DefaultWarmingConfig()
			if err := rig.store.SetMemberWarmingOverride(t.Context(), rig.did, relay.TierWarmed); err != nil {
				t.Fatal(err)
			}
			if err := relaystoretest.SetDomainLimits(t.Context(), rig.store, rig.did, rig.domain, 40, 200); err != nil {
				t.Fatal(err)
			}
			at := time.Now().UTC()
			if err := rig.store.CheckAndIncrementSendRates(t.Context(), rig.did, rig.domain, 3, 40, 200, 100, 1000, at); err != nil {
				t.Fatal(err)
			}
			if tc.other > 0 {
				if err := rig.store.CheckAndIncrementSendRates(t.Context(), rig.did, "other.example.test", tc.other, 100, 1000, 100, 1000, at); err != nil {
					t.Fatal(err)
				}
			}
			key := rig.withServiceAuth(t)
			rig.h.pdsInboxIssuer = xrpcTestAppDID
			rig.h.pdsHost = &fakePDSAttemptHost{}
			claims := xrpcClaims("allowance-budgets")
			claims["lxm"] = "email.atmos.pdsSendingAllowance"
			req := httptest.NewRequest("POST", "/internal/pds-submission/allowance", strings.NewReader(fmt.Sprintf(`{"actorDid":%q,"sender":%q}`, rig.did, "alice@"+rig.domain)))
			req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
			// A paid Inbox hint cannot lift a Builders domain's limits.
			req.Header.Set("X-Comail-Inbox-Plan", "pro")
			rec := httptest.NewRecorder()
			rig.h.HandlePDSSendingAllowance(rec, req)
			var response struct {
				Hourly, Daily struct{ Limit, Remaining int }
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatalf("status=%d body=%s err=%v", rec.Code, rec.Body.String(), err)
			}
			if rec.Code != http.StatusOK || response.Hourly.Limit != 40 || response.Hourly.Remaining != tc.remainingHour || response.Daily.Limit != 200 || response.Daily.Remaining != 197 {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestPDSSendingAllowanceDoesNotQueueSenderAlerts(t *testing.T) {
	rig := newInboxWarmingTestRig(t)
	rig.h.domainControlVerifier = &stubSenderDomainControlVerifier{ok: false}
	rig.h.memberHealth = webhooks.NewMemberHealthNotifier(webhooks.NewEmitter(rig.store))
	secret, err := relaystore.NewWebhookSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.store.CreateWebhookEndpoint(t.Context(), &relaystore.WebhookEndpoint{
		MemberDID: rig.did, URL: "https://example.test/hook", Secret: secret,
		EventFilter: "*", Active: relaystore.WebhookEndpointActive,
	}); err != nil {
		t.Fatal(err)
	}
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	rig.h.pdsHost = &fakePDSAttemptHost{}
	claims := xrpcClaims("allowance-no-alert")
	claims["lxm"] = "email.atmos.pdsSendingAllowance"
	req := httptest.NewRequest("POST", "/internal/pds-submission/allowance", strings.NewReader(`{"actorDid":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","sender":"alice@comail.at"}`))
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	req.Header.Set("X-Comail-Inbox-Mailbox", "alice@comail.at")
	rec := httptest.NewRecorder()
	rig.h.HandlePDSSendingAllowance(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("sender control check was bypassed")
	}
	deliveries, err := rig.store.ListWebhookDeliveries(t.Context(), rig.did, 0, 10, 0)
	if err != nil || len(deliveries) != 0 {
		t.Fatalf("read queued sender alerts: %d %v", len(deliveries), err)
	}
}
