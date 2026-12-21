// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestSendingSafetyMetricsReadPersistentState(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	open := func() *relaystore.Store {
		t.Helper()
		store, err := relaystoretest.OpenPath(t, path)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	store := open()
	defer func() { _ = store.Close() }()
	const did = "did:plc:metricfixtureaaaaaaaaaaa"
	const domain = "private-sending.example"
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(relaystoretest.EnrollMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}, &relaystore.MemberDomain{
		DID: did, Domain: domain, DKIMRSAPriv: []byte("fixture"), DKIMEdPriv: []byte("fixture"),
	}))
	const inboxDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	const operator = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	check(store.EnableInboxDeliverySenders(ctx))
	_, err := store.SetInboxSendingPause(ctx, inboxDID, true, "private@reason.test", operator)
	check(err)
	_, err = store.SetInboxSendingPause(ctx, "", true, "private@reason.test", operator)
	check(err)
	check(store.PauseDomain(ctx, domain, "auto-pause: bounce rate private@reason.test"))
	_, err = store.SQLDB().ExecContext(ctx, "UPDATE domain_mail_state SET paused_at = ? WHERE domain = ?", now.Add(-2*time.Hour).Format(time.RFC3339), domain)
	check(err)
	check(store.SetMemberMailHold(ctx, did, relaystore.MailHoldSentinel, "private@operator.test"))
	check(relaystoretest.UpdateMemberStatus(ctx, store, did, relaystore.StatusSuspended, "private@operator.test"))
	check(store.RecordSentinelSubmission(ctx, did, 2, "fixture", now))
	check(store.UpdateSentinelTier(ctx, did, "orange", 0, now.Add(-2*time.Hour)))
	_, err = store.InsertSentinelAlert(ctx, &relaystore.SentinelAlert{
		MemberDID: did, RuleName: "test", AlertTier: "orange", CreatedAt: now.Add(-2 * time.Hour),
	})
	check(err)

	pending, err := store.EnqueueNotification(ctx, "fixture", "private@notification.test", nil)
	check(err)
	dead, err := store.EnqueueNotification(ctx, "fixture", "private@notification.test", nil)
	check(err)
	for range relaystore.MaxNotificationAttempts {
		check(store.MarkNotificationAttempted(ctx, dead, false, 60, "private text"))
	}

	endpoint, err := store.CreateWebhookEndpoint(ctx, &relaystore.WebhookEndpoint{
		MemberDID: did, URL: "https://private-webhook.example/", Secret: "synthetic", EventFilter: relaystore.WebhookEventMessageDelivered, Active: 1,
	})
	check(err)
	_, err = store.EnqueueWebhookDelivery(ctx, &relaystore.WebhookDelivery{
		MemberDID: did, EndpointID: endpoint, EventType: relaystore.WebhookEventMessageDelivered, Payload: []byte("{}"),
	})
	check(err)
	delivery, err := store.EnqueueWebhookDelivery(ctx, &relaystore.WebhookDelivery{
		MemberDID: did, EndpointID: endpoint, EventType: relaystore.WebhookEventMessageDelivered, Payload: []byte("{}"),
	})
	check(err)
	check(store.MarkWebhookDeliveryRetry(ctx, delivery, endpoint, 410, "private text", now, true))

	for _, restart := range []bool{false, true} {
		if restart {
			check(store.Close())
			store = open()
		}
		registry := prometheus.NewPedanticRegistry()
		NewSendingSafetyMetrics(registry, store)
		for _, c := range []struct {
			name   string
			labels map[string]string
			want   float64
		}{
			{"sending_blocks", map[string]string{"scope": "domain", "reason": "bounce_rate", "age": "1h_to_1d"}, 1},
			{"sending_blocks", map[string]string{"scope": "member", "reason": "suspended", "age": "under_1h"}, 1},
			{"sending_blocks", map[string]string{"scope": "member", "reason": "all_domains_paused", "age": "1h_to_1d"}, 1},
			{"sending_blocks", map[string]string{"scope": "member", "reason": "sentinel_hold", "age": "under_1h"}, 1},
			{"sending_blocks", map[string]string{"scope": "member", "reason": "any", "age": "1h_to_1d"}, 1},
			{"sending_blocks", map[string]string{"scope": "inbox_domain", "reason": "inbox_pause", "age": "under_1h"}, 1},
			{"sending_blocks", map[string]string{"scope": "inbox_sender", "reason": "inbox_pause", "age": "under_1h"}, 1},
			{"sending_blocks", map[string]string{"scope": "inbox_sender", "reason": "any", "age": "under_1h"}, 1},
			{"sentinel_profiles", map[string]string{"tier": "orange"}, 1},
			{"sentinel_unresolved_alerts", map[string]string{"tier": "orange"}, 1},
			{"notification_rows", map[string]string{"state": "pending"}, 1},
			{"notification_rows", map[string]string{"state": "dead_letter"}, 1},
			{"webhook_delivery_rows", map[string]string{"direction": "outbound", "state": "pending"}, 1},
			{"webhook_delivery_rows", map[string]string{"direction": "outbound", "state": "dead_letter"}, 1},
		} {
			if got := safetyGauge(t, registry, c.name, c.labels); got != c.want {
				t.Errorf("restarted=%t %s %v = %v, want %v", restart, c.name, c.labels, got, c.want)
			}
		}
		pausedAge := safetyGauge(t, registry, "sending_block_oldest_seconds", map[string]string{"scope": "domain", "reason": "bounce_rate"})
		if pausedAge < (2 * time.Hour).Seconds() {
			t.Errorf("oldest pause age = %v", pausedAge)
		}
		age := safetyGauge(t, registry, "sentinel_oldest_unresolved_alert_seconds", map[string]string{"tier": "orange"})
		if age < (2 * time.Hour).Seconds() {
			t.Errorf("oldest unresolved alert age = %v", age)
		}
	}
	registry := prometheus.NewPedanticRegistry()
	NewSendingSafetyMetrics(registry, store)
	check(store.UnpauseDomain(ctx, domain))
	_, err = store.SetInboxSendingPause(ctx, inboxDID, false, "resume", operator)
	check(err)
	_, _, err = store.ReleaseSentinelMailHold(ctx, did)
	check(err)
	check(relaystoretest.UpdateMemberStatus(ctx, store, did, relaystore.StatusActive, ""))
	check(store.MarkNotificationAttempted(ctx, pending, false, 60, "retry"))
	_, err = store.ResolveActiveSentinelTierAlerts(ctx, did, now)
	check(err)
	if got := safetyGauge(t, registry, "sending_blocks", map[string]string{"scope": "member", "reason": "any", "age": "1h_to_1d"}); got != 0 {
		t.Errorf("reactivated member counted as blocked: %v", got)
	}
	if got := safetyGauge(t, registry, "sending_blocks", map[string]string{"scope": "domain", "reason": "bounce_rate", "age": "1h_to_1d"}); got != 0 {
		t.Errorf("unpaused domain counted as paused: %v", got)
	}
	if got := safetyGauge(t, registry, "sending_blocks", map[string]string{"scope": "inbox_sender", "reason": "any", "age": "under_1h"}); got != 0 {
		t.Errorf("unpaused Inbox actor counted as paused: %v", got)
	}
	if got := safetyGauge(t, registry, "sentinel_unresolved_alerts", map[string]string{"tier": "orange"}); got != 0 {
		t.Errorf("resolved alert counted as unresolved: %v", got)
	}
	if got := safetyGauge(t, registry, "notification_rows", map[string]string{"state": "retry"}); got != 1 {
		t.Errorf("retry count = %v, want 1", got)
	}
}

func TestSendingSafetyMetricsSuspensionAgeAfterAcknowledgement(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	accounts := relaystoretest.Accounts(store)
	now := time.Now().UTC()
	const did = "did:plc:suspension"
	const legacy = "did:plc:legacy"
	for _, member := range []*relaystore.Member{
		{DID: did, Status: relaystore.StatusActive},
		{DID: legacy, Status: relaystore.StatusSuspended, CreatedAt: now.Add(-72 * time.Hour), UpdatedAt: now},
	} {
		if err := relaystoretest.InsertMember(ctx, store, member); err != nil {
			t.Fatal(err)
		}
	}
	registry := prometheus.NewPedanticRegistry()
	NewSendingSafetyMetrics(registry, store)
	assertCount := func(age string, want float64) {
		t.Helper()
		labels := map[string]string{"scope": "member", "reason": "suspended", "age": age}
		if got := safetyGauge(t, registry, "sending_blocks", labels); got != want {
			t.Errorf("suspended count for age %s = %v, want %v", age, got, want)
		}
	}
	if _, err := accounts.ExecContext(ctx, "UPDATE members SET status='suspended' WHERE did=?", did); err != nil {
		t.Fatal(err)
	}
	since := now.Add(-72 * time.Hour).Format(time.RFC3339Nano)
	var id int64
	if err := accounts.QueryRowContext(ctx, `INSERT INTO account_effects (did, kind, previous_status, current_status, occurred_at)
		VALUES (?, 'member.status', 'active', 'suspended', ?) RETURNING id`, did, since).Scan(&id); err != nil {
		t.Fatal(err)
	}
	assertCount("1d_to_7d", 1)
	if err := store.ApplyAccountEffect(ctx, relaystore.AccountEffect{ID: id, DID: did, Kind: "member.status"}); err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.ExecContext(ctx, "DELETE FROM account_effects WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.ExecContext(ctx, "UPDATE members SET hourly_limit=?, updated_at=? WHERE did=?", 10, now.Format(time.RFC3339Nano), did); err != nil {
		t.Fatal(err)
	}
	assertCount("1d_to_7d", 1)
	assertCount("unknown", 1)
	assertCount("under_1h", 0)

	acknowledge := func(previous, current string, oldRelay bool) {
		t.Helper()
		stamp := now.Format(time.RFC3339Nano)
		if _, err := accounts.ExecContext(ctx, "UPDATE members SET status=? WHERE did=?", current, did); err != nil {
			t.Fatal(err)
		}
		id++
		if _, err := accounts.ExecContext(ctx, `INSERT INTO account_effects (id, did, kind, previous_status, current_status, occurred_at)
			VALUES (?, ?, 'member.status', ?, ?, ?)`, id, did, previous, current, stamp); err != nil {
			t.Fatal(err)
		}
		if oldRelay {
			// The previous Relay advances the cursor without writing status age fields.
			if _, err := store.SQLDB().ExecContext(ctx, `UPDATE member_mail_state SET last_account_effect_id=?, mail_updated_at=?
				WHERE member_did=?`, id, stamp, did); err != nil {
				t.Fatal(err)
			}
		} else if err := store.ApplyAccountEffect(ctx, relaystore.AccountEffect{ID: id, DID: did, Kind: "member.status"}); err != nil {
			t.Fatal(err)
		}
		if _, err := accounts.ExecContext(ctx, "DELETE FROM account_effects WHERE id=?", id); err != nil {
			t.Fatal(err)
		}
	}
	acknowledge("suspended", "suspended", false)
	assertCount("1d_to_7d", 1)
	acknowledge("suspended", "active", true)
	acknowledge("active", "suspended", true)
	assertCount("1d_to_7d", 0)
	assertCount("unknown", 2)
	acknowledge("suspended", "suspended", false)
	assertCount("unknown", 2)
	acknowledge("suspended", "active", false)
	acknowledge("active", "suspended", false)
	assertCount("under_1h", 1)
}

func TestSendingSafetyMetricsInboxPauseWithAccountSuspension(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	const operator = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	if err := store.EnableInboxDeliverySenders(ctx); err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetInboxSendingPause(ctx, did, true, "test pause", operator); err != nil {
		t.Fatal(err)
	}
	accounts := relaystoretest.Accounts(store)
	if _, err := accounts.ExecContext(ctx, `UPDATE members SET status='suspended' WHERE did=?`, did); err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.ExecContext(ctx, `INSERT INTO account_effects (did, kind, previous_status, current_status, occurred_at)
		VALUES (?, 'member.status', 'active', 'suspended', ?)`, did, time.Now().Add(-2*time.Hour).UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	registry := prometheus.NewPedanticRegistry()
	NewSendingSafetyMetrics(registry, store)
	for _, tc := range []struct {
		reason, age string
		want        float64
	}{
		{"inbox_pause", "under_1h", 1},
		{"suspended", "1h_to_1d", 1},
		{"any", "1h_to_1d", 1},
		{"any", "under_1h", 0},
	} {
		labels := map[string]string{"scope": "inbox_sender", "reason": tc.reason, "age": tc.age}
		if got := safetyGauge(t, registry, "sending_blocks", labels); got != tc.want {
			t.Errorf("Inbox sender count for %s/%s = %v, want %v", tc.reason, tc.age, got, tc.want)
		}
	}
}

func TestSendingSafetyMetricsInboxOnlyMailHolds(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	if err := store.EnableInboxDeliverySenders(ctx); err != nil {
		t.Fatal(err)
	}
	const did = "did:plc:inboxonly"
	if _, err := store.InboxDeliverySender(ctx, did); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{relaystore.MailHoldBounce, relaystore.MailHoldSentinel} {
		if err := store.SetMemberMailHold(ctx, did, source, "test hold"); err != nil {
			t.Fatal(err)
		}
	}
	registry := prometheus.NewPedanticRegistry()
	NewSendingSafetyMetrics(registry, store)
	for _, reason := range []string{"bounce_hold", "sentinel_hold", "any"} {
		labels := map[string]string{"scope": "inbox_sender", "reason": reason, "age": "under_1h"}
		if got := safetyGauge(t, registry, "sending_blocks", labels); got != 1 {
			t.Errorf("Inbox-only sender count for %s = %v, want 1", reason, got)
		}
	}
}

func TestSendingSafetyMetricsReapplyingHoldKeepsItsAge(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:repeatedhold"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	// Simulate a hold written before Relay tracked its start separately.
	since := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := store.SQLDB().ExecContext(ctx, `INSERT INTO member_mail_holds (member_did, source, reason, held_at)
		VALUES (?, 'bounce', 'original bounce rate', ?)`, did, since); err != nil {
		t.Fatal(err)
	}
	registry := prometheus.NewPedanticRegistry()
	NewSendingSafetyMetrics(registry, store)
	assertAge := func() {
		t.Helper()
		labels := map[string]string{"scope": "member", "reason": "bounce_hold", "age": "1h_to_1d"}
		if got := safetyGauge(t, registry, "sending_blocks", labels); got != 1 {
			t.Errorf("older bounce holds = %v, want 1", got)
		}
	}
	assertAge()
	for _, reason := range []string{"updated bounce rate", "latest bounce rate"} {
		if err := store.SetMemberMailHold(ctx, did, relaystore.MailHoldBounce, reason); err != nil {
			t.Fatal(err)
		}
		assertAge()
	}
	var latestReason, heldAt string
	if err := store.SQLDB().QueryRowContext(ctx, `SELECT reason, held_at FROM member_mail_holds WHERE member_did=?`, did).Scan(&latestReason, &heldAt); err != nil {
		t.Fatal(err)
	}
	if latestReason != "latest bounce rate" || heldAt <= since {
		t.Errorf("latest hold update = %q at %q, want latest bounce rate after %q", latestReason, heldAt, since)
	}
}

func TestSendingSafetyMetricsHoldDuringActivationHandoff(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	if err := store.EnableInboxDeliverySenders(ctx); err != nil {
		t.Fatal(err)
	}
	const did = "did:plc:activation"
	if err := relaystoretest.EnrollMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}, &relaystore.MemberDomain{
		DID: did, Domain: "activation.example", DKIMRSAPriv: []byte("fixture"), DKIMEdPriv: []byte("fixture"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InboxDeliverySender(ctx, did); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMemberMailHold(ctx, did, relaystore.MailHoldSentinel, "test hold"); err != nil {
		t.Fatal(err)
	}
	registry := prometheus.NewPedanticRegistry()
	NewSendingSafetyMetrics(registry, store)
	assertCount := func(scope string, want float64) {
		t.Helper()
		labels := map[string]string{"scope": scope, "reason": "sentinel_hold", "age": "under_1h"}
		if got := safetyGauge(t, registry, "sending_blocks", labels); got != want {
			t.Errorf("Sentinel hold count for %s = %v, want %v", scope, got, want)
		}
	}
	assertCount("member", 1)
	var id int64
	if err := relaystoretest.Accounts(store).QueryRowContext(ctx, `INSERT INTO account_effects (did, kind, previous_status, current_status, occurred_at)
		VALUES (?, 'member.status', 'active', 'active', ?) RETURNING id`, did, time.Now().UTC().Format(time.RFC3339Nano)).Scan(&id); err != nil {
		t.Fatal(err)
	}
	assertCount("member", 0)
	assertCount("inbox_sender", 1)
	if err := store.ApplyAccountEffect(ctx, relaystore.AccountEffect{ID: id, DID: did, Kind: "member.status"}); err != nil {
		t.Fatal(err)
	}
	assertCount("inbox_sender", 0)
	if err := store.SetMemberMailHold(ctx, did, relaystore.MailHoldSentinel, "new hold"); err != nil {
		t.Fatal(err)
	}
	assertCount("member", 1)
}

func TestSendingSafetyMetricsInboxAccountBlocks(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	if err := store.EnableInboxDeliverySenders(ctx); err != nil {
		t.Fatal(err)
	}
	const deleting = "did:plc:deleting"
	const inactive = "did:plc:inactive"
	for _, did := range []string{deleting, inactive} {
		if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.InboxDeliverySender(ctx, did); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := relaystoretest.CreateDeletionRequest(ctx, store, deleting, "test deletion", time.Now().Add(-2*time.Hour), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.UpdateMemberStatus(ctx, store, inactive, "inactive", "test inactive status"); err != nil {
		t.Fatal(err)
	}
	registry := prometheus.NewPedanticRegistry()
	NewSendingSafetyMetrics(registry, store)
	for reason, age := range map[string]string{"deletion_pending": "1h_to_1d", "account_inactive": "under_1h"} {
		labels := map[string]string{"scope": "inbox_sender", "reason": reason, "age": age}
		if got := safetyGauge(t, registry, "sending_blocks", labels); got != 1 {
			t.Errorf("Inbox sender count for %s = %v, want 1", reason, got)
		}
		delete(labels, "age")
		if got := safetyGauge(t, registry, "sending_block_oldest_seconds", labels); got <= 0 {
			t.Errorf("oldest Inbox block age for %s = %v, want a positive age", reason, got)
		}
	}
}

func TestSendingSafetyMetricsOspreyEnterpriseException(t *testing.T) {
	store, err := relaystoretest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	const standard, exempt, content, suspended = "did:plc:standard", "did:plc:enterprise", "did:plc:content", "did:plc:generic"
	for _, did := range []string{standard, exempt, content, suspended} {
		class := relaystore.AccountClassEnterprise
		if did == standard {
			class = relaystore.AccountClassStandard
		}
		if err := relaystoretest.EnrollMember(t.Context(), store, &relaystore.Member{DID: did, AccountClass: class, Status: relaystore.StatusActive}, &relaystore.MemberDomain{
			DID: did, Domain: strings.TrimPrefix(did, "did:plc:") + ".example", DKIMRSAPriv: []byte("fixture"), DKIMEdPriv: []byte("fixture"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	var mode atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
			return
		case 2:
			_, _ = w.Write([]byte(`{"labels":{}}`))
			return
		}
		label := "domain_spray_suspended"
		switch r.URL.Query().Get("entity_id") {
		case suspended:
			label = "auto_suspended"
		case content:
			label = "content_spray_extreme"
		}
		_, _ = fmt.Fprintf(w, `{"labels":{%q:{"status":1,"reasons":{"fixture":{"created_at":%q}}}}}`, label, time.Now().UTC().Add(-48*time.Hour).Format(time.RFC3339))
	}))
	t.Cleanup(server.Close)
	registry := prometheus.NewPedanticRegistry()
	metrics := NewSendingSafetyMetrics(registry, store)
	enforcer := NewOspreyEnforcer(server.URL, server.Client())
	if err := metrics.RefreshOsprey(t.Context(), enforcer); err != nil {
		t.Fatal(err)
	}
	for label, want := range map[string]float64{"blocked": 2, "enterprise_exception": 2} {
		if got := safetyGauge(t, registry, "osprey_sending_members", map[string]string{"decision": label}); got != want {
			t.Errorf("%s members = %v, want %v", label, got, want)
		}
	}
	if got := safetyGauge(t, registry, "sending_blocks", map[string]string{"scope": "member", "reason": "any", "age": "1d_to_7d"}); got != 2 {
		t.Errorf("Osprey-blocked member age count = %v, want 2", got)
	}
	mode.Store(1)
	if err := metrics.RefreshOsprey(t.Context(), enforcer); err == nil {
		t.Fatal("failed Osprey refresh reported success")
	}
	if got := safetyGauge(t, registry, "safety_snapshot_available", map[string]string{"source": "osprey"}); got != 0 {
		t.Errorf("failed Osprey refresh reported fresh: %v", got)
	}
	if got := safetyGauge(t, registry, "osprey_sending_members", map[string]string{"decision": "blocked"}); got != 2 {
		t.Errorf("failed refresh cleared blocked members: %v", got)
	}
	mode.Store(2)
	if err := metrics.RefreshOsprey(t.Context(), enforcer); err != nil {
		t.Fatal(err)
	}
	if got := safetyGauge(t, registry, "osprey_sending_members", map[string]string{"decision": "blocked"}); got != 0 {
		t.Errorf("cleared Osprey labels still block members: %v", got)
	}
}

func safetyGauge(t *testing.T, registry *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		for _, metric := range family.Metric {
			same := len(metric.Label) == len(labels)
			for _, label := range metric.Label {
				v := label.GetValue()
				if strings.ContainsAny(v, "@:") || strings.Contains(v, "private") {
					t.Fatalf("private metric label: %q", v)
				}
				same = same && labels[label.GetName()] == v
			}
			if family.GetName() == "atmosphere_relay_"+name && same {
				return metric.GetGauge().GetValue()
			}
		}
	}
	t.Fatalf("missing %s %v", name, labels)
	return 0
}
