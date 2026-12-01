// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/webhooks"
)

type recordingBounceSentinel struct {
	calls int
}

func (s *recordingBounceSentinel) RecordBounce(context.Context, string, string) {
	s.calls++
}

// captureLog restores the process logger when the test finishes.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	prev := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(prev)
		log.SetFlags(prevFlags)
	})
	return buf
}

// newHandlerForTest uses isolated SQLite storage and a disabled Osprey emitter.
func newHandlerForTest(t *testing.T) (*deliveryResultHandler, *relaystore.Store) {
	t.Helper()
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { store.Close() })

	return &deliveryResultHandler{
		store:           store,
		metrics:         relay.NewMetrics(prometheus.NewRegistry()),
		ospreyEmitter:   &osprey.Emitter{},
		bounceProcessor: relay.NewBounceProcessor(store, relay.DefaultBounceConfig()),
		sentinel:        nil,
		warmupBreaker:   relay.NewDestinationCircuitBreaker(relay.DefaultCircuitBreakerConfig()),
		webhookEmitter:  nil,
	}, store
}

func TestHandle_OperatorWarmup_DoesNotEmitOrphan(t *testing.T) {
	buf := captureLog(t)
	h, _ := newHandlerForTest(t)

	h.Handle(relay.DeliveryResult{
		EntryID:   0, // no warming row recorded for this fixture
		MemberDID: "did:operator:comail-at-warmup",
		Recipient: "seed@gmail.com",
		Status:    "sent",
		SMTPCode:  250,
	})

	logs := buf.String()
	if strings.Contains(logs, "delivery.orphan") {
		t.Errorf("operator-warmup must NOT emit delivery.orphan; logs:\n%s", logs)
	}
	if !strings.Contains(logs, "opwarmup.delivery_result") {
		t.Errorf("operator-warmup should emit opwarmup.delivery_result for telemetry; logs:\n%s", logs)
	}
	if !strings.Contains(logs, "status=sent") {
		t.Errorf("opwarmup line should record status=sent; logs:\n%s", logs)
	}
}

func TestHandle_OperatorWarmup_BouncedSkipsBounceProcessor(t *testing.T) {
	buf := captureLog(t)
	h, _ := newHandlerForTest(t)

	// A threshold of one makes a recorded bounce observable through IsOpen.
	cfg := relay.DefaultCircuitBreakerConfig()
	cfg.Threshold = 1
	h.warmupBreaker = relay.NewDestinationCircuitBreaker(cfg)

	beforeBounceCount := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard"))

	h.Handle(relay.DeliveryResult{
		EntryID:   0,
		MemberDID: "did:operator:comail-at-warmup",
		Recipient: "seed@gmail.com",
		Status:    "bounced",
		SMTPCode:  550,
		Error:     "550 5.1.1 mailbox does not exist",
	})

	logs := buf.String()
	if strings.Contains(logs, "delivery.orphan") {
		t.Errorf("operator-warmup must NOT emit delivery.orphan; logs:\n%s", logs)
	}
	if !strings.Contains(logs, "opwarmup.delivery_result") || !strings.Contains(logs, "status=bounced") {
		t.Errorf("operator-warmup bounce should emit opwarmup.delivery_result status=bounced; logs:\n%s", logs)
	}
	if strings.Contains(logs, "bounce.process_error") || strings.Contains(logs, "bounce.action") {
		t.Errorf("operator-warmup must NOT touch the bounce processor; logs:\n%s", logs)
	}

	if !h.warmupBreaker.IsOpen("seed@gmail.com") {
		t.Errorf("warmupBreaker.RecordBounce was not invoked for operator-warmup bounce — kept-set claim broken")
	}

	afterBounceCount := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard"))
	if delta := afterBounceCount - beforeBounceCount; delta != 1 {
		t.Errorf("bounces_total{type=hard} delta = %v, want 1 (operator-warmup hard bounce should count toward relay rate)", delta)
	}
}

// The log audit matches this prefix and ordered fields; formatting is an operational contract.
func TestHandle_OperatorWarmup_LogLineShape(t *testing.T) {
	buf := captureLog(t)
	h, _ := newHandlerForTest(t)

	h.Handle(relay.DeliveryResult{
		EntryID:   0,
		MemberDID: "did:operator:comail-at-warmup",
		Recipient: "seed@gmail.com",
		Status:    "sent",
		SMTPCode:  250,
	})

	logs := buf.String()
	wantPattern := regexp.MustCompile(
		`opwarmup\.delivery_result: did=did:operator:[^ ]+ to_domain=[^ ]+ status=sent smtp_code=\d+`,
	)
	if !wantPattern.MatchString(logs) {
		t.Errorf("opwarmup.delivery_result line shape changed — log-audit rule may stop matching.\n"+
			"want pattern: %s\nactual logs:\n%s", wantPattern.String(), logs)
	}
}

func TestHandle_MemberDelivery_MissingDBRow_StillEmitsOrphan(t *testing.T) {
	buf := captureLog(t)
	h, _ := newHandlerForTest(t)

	h.Handle(relay.DeliveryResult{
		EntryID:   999_999,
		MemberDID: "did:plc:realmember",
		Recipient: "user@example.com",
		Status:    "sent",
		SMTPCode:  250,
	})

	logs := buf.String()
	if !strings.Contains(logs, "delivery.orphan: entry_id=999999 status=sent") {
		t.Errorf("real member delivery with missing DB row must still emit delivery.orphan; logs:\n%s", logs)
	}
	if strings.Contains(logs, "opwarmup.delivery_result") {
		t.Errorf("real member path must NOT emit opwarmup.delivery_result; logs:\n%s", logs)
	}
}

func TestIsSharedPlatformWarmupDID(t *testing.T) {
	cases := []struct {
		did  string
		want bool
	}{
		{"did:operator:comail-at-warmup", true},
		{"did:operator:other-synthetic", true},
		{"did:plc:realmember", false},
		{"did:web:example.com", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isSharedPlatformWarmupDID(c.did); got != c.want {
			t.Errorf("isSharedPlatformWarmupDID(%q) = %v, want %v", c.did, got, c.want)
		}
	}
}

// Exhausted transient failures are soft; SMTP 5xx failures reach hard-bounce reputation hooks.
func TestHandle_MemberBounceSeverity(t *testing.T) {
	for _, tc := range []struct {
		name          string
		smtpCode      int
		wantKind      string
		wantSentinel  int
		wantHardDelta float64
		wantSoftDelta float64
		wantStatus    string
	}{
		{
			name: "transport failure after retries", smtpCode: 0,
			wantKind: "bounce_soft", wantSoftDelta: 1,
			wantStatus: relaystore.StatusActive,
		},
		{
			name: "450 after retries", smtpCode: 450,
			wantKind: "bounce_soft", wantSoftDelta: 1,
			wantStatus: relaystore.StatusActive,
		},
		{
			name: "permanent 550", smtpCode: 550,
			wantKind: "bounce_hard", wantSentinel: 1, wantHardDelta: 1,
			wantStatus: relaystore.StatusSuspended,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store := newHandlerForTest(t)
			ctx := context.Background()
			did := "did:plc:severity-test"
			if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
				DID: did, Status: relaystore.StatusActive,
				HourlyLimit: 100, DailyLimit: 1000,
				CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
			}); err != nil {
				t.Fatalf("InsertMember: %v", err)
			}
			messageID := fmt.Sprintf("<severity-%d@example.com>", tc.smtpCode)
			entryID, err := store.InsertMessage(ctx, &relaystore.Message{
				MemberDID: did,
				FromAddr:  "sender@example.com",
				ToAddr:    "recipient@example.net",
				MessageID: messageID,
				Status:    relaystore.MsgQueued,
				CreatedAt: time.Now().UTC(),
			})
			if err != nil {
				t.Fatalf("InsertMessage: %v", err)
			}

			sentinelRecorder := &recordingBounceSentinel{}
			h.sentinel = sentinelRecorder
			bounceCfg := relay.DefaultBounceConfig()
			bounceCfg.MinSendsForBounce = 1
			h.bounceProcessor = relay.NewBounceProcessor(store, bounceCfg)
			hardBefore := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard"))
			softBefore := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("soft"))

			h.Handle(relay.DeliveryResult{
				EntryID: entryID, MemberDID: did,
				Recipient: "recipient@example.net",
				Status:    "bounced", SMTPCode: tc.smtpCode,
				Error: "terminal delivery failure",
			})

			if sentinelRecorder.calls != tc.wantSentinel {
				t.Errorf("Sentinel RecordBounce calls = %d, want %d", sentinelRecorder.calls, tc.wantSentinel)
			}
			if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard")) - hardBefore; got != tc.wantHardDelta {
				t.Errorf("hard bounce metric delta = %v, want %v", got, tc.wantHardDelta)
			}
			if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("soft")) - softBefore; got != tc.wantSoftDelta {
				t.Errorf("soft bounce metric delta = %v, want %v", got, tc.wantSoftDelta)
			}

			rows, err := store.ListBounces(ctx, relaystore.BounceListFilter{MemberDID: did, Limit: 10})
			if err != nil {
				t.Fatalf("ListBounces: %v", err)
			}
			if len(rows) != 1 {
				t.Fatalf("ListBounces rows = %d, want 1", len(rows))
			}
			if rows[0].BounceEventType != tc.wantKind {
				t.Errorf("feedback type = %q, want %q", rows[0].BounceEventType, tc.wantKind)
			}
			if rows[0].MessageID != messageID {
				t.Errorf("feedback correlation message ID = %q, want %q", rows[0].MessageID, messageID)
			}
			member, err := store.GetMember(ctx, did)
			if err != nil {
				t.Fatalf("GetMember: %v", err)
			}
			if member.Status != tc.wantStatus {
				t.Errorf("member status = %q, want %q", member.Status, tc.wantStatus)
			}
		})
	}
}

func TestHandle_NullMXUndeliverableDoesNotAffectReputation(t *testing.T) {
	h, store := newHandlerForTest(t)
	ctx := context.Background()
	const did = "did:plc:nullmxreputationtest"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	entryID, err := store.InsertMessage(ctx, &relaystore.Message{
		MemberDID: did,
		FromAddr:  "sender@member.example",
		ToAddr:    "migrated@example.com",
		MessageID: "<null-mx@member.example>",
		Status:    relaystore.MsgQueued,
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}

	hardBefore := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard"))
	softBefore := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("soft"))
	h.Handle(relay.DeliveryResult{
		EntryID: entryID, MemberDID: did,
		Recipient: "migrated@example.com",
		Status:    relay.DeliveryStatusUndeliverable, SMTPCode: 556,
		Error: "recipient domain publishes a null MX",
	})

	msg, err := store.GetMessage(ctx, entryID)
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if msg.Status != relaystore.MsgFailed {
		t.Errorf("message status = %q, want %q", msg.Status, relaystore.MsgFailed)
	}
	if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard")) - hardBefore; got != 0 {
		t.Errorf("hard bounce metric delta = %v, want 0", got)
	}
	if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("soft")) - softBefore; got != 0 {
		t.Errorf("soft bounce metric delta = %v, want 0", got)
	}
	rows, err := store.ListBounces(ctx, relaystore.BounceListFilter{MemberDID: did, Limit: 10})
	if err != nil {
		t.Fatalf("ListBounces: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("feedback rows = %d, want 0", len(rows))
	}
}

func TestHandle_AuthorizationBlockedFailsWithoutBounceReputation(t *testing.T) {
	h, store := newHandlerForTest(t)
	ctx := context.Background()
	const did = "did:plc:authorizationblocked"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	entryID, err := store.InsertMessage(ctx, &relaystore.Message{
		MemberDID: did, FromAddr: "sender@member.example", ToAddr: "person@example.com",
		MessageID: "<authorization-blocked@member.example>", Status: relaystore.MsgQueued,
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}

	hardBefore := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard"))
	softBefore := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("soft"))
	h.Handle(relay.DeliveryResult{
		EntryID: entryID, MemberDID: did, Recipient: "person@example.com",
		Status: relay.DeliveryStatusAuthorizationBlocked, Error: "domain_control_invalid",
	})

	msg, err := store.GetMessage(ctx, entryID)
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if msg.Status != relaystore.MsgFailed {
		t.Errorf("message status = %q, want %q", msg.Status, relaystore.MsgFailed)
	}
	if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard")) - hardBefore; got != 0 {
		t.Errorf("hard bounce metric delta = %v, want 0", got)
	}
	if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("soft")) - softBefore; got != 0 {
		t.Errorf("soft bounce metric delta = %v, want 0", got)
	}
}

func TestHandle_ProviderBlockDoesNotAffectMemberReputation(t *testing.T) {
	h, store := newHandlerForTest(t)
	ctx := context.Background()
	const did = "did:plc:providerblockreputationtest"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	entryID, err := store.InsertMessage(ctx, &relaystore.Message{
		MemberDID: did,
		FromAddr:  "sender@member.example",
		ToAddr:    "user@outlook.com",
		MessageID: "<provider-block@member.example>",
		Status:    relaystore.MsgQueued,
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}

	h.sentinel = &recordingBounceSentinel{}
	hardBefore := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard"))
	providerBefore := testutil.ToFloat64(h.metrics.ProviderBlocksTotal.WithLabelValues("microsoft", "s3150"))
	h.Handle(relay.DeliveryResult{
		EntryID: entryID, MemberDID: did,
		Recipient:      "user@outlook.com",
		Status:         relay.DeliveryStatusProviderBlocked,
		SMTPCode:       550,
		Error:          "MAIL FROM: 550 5.7.1 network is on our block list (S3150)",
		Provider:       "microsoft",
		ProviderReason: "s3150",
	})

	msg, err := store.GetMessage(ctx, entryID)
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if msg.Status != relaystore.MsgFailed {
		t.Errorf("message status = %q, want %q", msg.Status, relaystore.MsgFailed)
	}
	if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard")) - hardBefore; got != 0 {
		t.Errorf("hard bounce metric delta = %v, want 0", got)
	}
	if got := testutil.ToFloat64(h.metrics.ProviderBlocksTotal.WithLabelValues("microsoft", "s3150")) - providerBefore; got != 1 {
		t.Errorf("provider-block metric delta = %v, want 1", got)
	}
	if got := h.sentinel.(*recordingBounceSentinel).calls; got != 0 {
		t.Errorf("sentinel calls = %d, want 0", got)
	}
	rows, err := store.ListBounces(ctx, relaystore.BounceListFilter{MemberDID: did, Limit: 10})
	if err != nil {
		t.Fatalf("ListBounces: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("bounce rows = %d, want 0", len(rows))
	}
	holds, err := store.ListProviderDeliveryHolds(ctx, 10)
	if err != nil {
		t.Fatalf("ListProviderDeliveryHolds: %v", err)
	}
	if len(holds) != 1 || !holds[0].Active || holds[0].Provider != "microsoft" || holds[0].BlockCount != 1 {
		t.Errorf("provider holds = %+v, want one active Microsoft incident", holds)
	}
}

// Only permanent address failures create suppressions. Policy and quota failures
// remain member bounces without changing pool-wide suppression state.
func TestHandle_HardBounce_SuppressesOnlyAddressFailures(t *testing.T) {
	for _, tc := range []struct {
		name           string
		smtpCode       int
		errText        string
		wantSuppressed bool
	}{
		{"5.1.1 user unknown", 550, "RCPT TO: 550 5.1.1 The email account that you tried to reach does not exist", true},
		{"5.2.1 mailbox disabled", 550, "RCPT TO: 550 5.2.1 The email account that you tried to reach is disabled", true},
		{"5.7.1 policy block", 550, "RCPT TO: 550 5.7.1 Our system has detected that this message is likely unsolicited", false},
		{"5.2.2 mailbox full", 552, "RCPT TO: 552 5.2.2 The email account is over quota", false},
		{"bare 550 mailbox unavailable", 550, "RCPT TO: 550 Requested action not taken: mailbox unavailable", false},
		{"bare sender domain missing", 550, "MAIL FROM: 550 sender domain does not exist", false},
		{"bare sender user unknown", 550, "MAIL FROM: 550 user unknown", false},
		{"generic code with ambiguous text", 550, "RCPT TO: 550 5.0.0 user unknown", false},
		{"bare recipient user unknown", 550, "RCPT TO: 550 user unknown", false},
		{"soft 450 with user-unknown text", 450, "RCPT TO: 450 4.1.1 User unknown (greylisted)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store := newHandlerForTest(t)
			ctx := context.Background()
			did := "did:plc:suppress-test"
			if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
				DID: did, Status: relaystore.StatusActive,
				HourlyLimit: 100, DailyLimit: 1000,
				CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
			}); err != nil {
				t.Fatalf("InsertMember: %v", err)
			}
			const recipient = "recipient@example.net"
			entryID, err := store.InsertMessage(ctx, &relaystore.Message{
				MemberDID: did,
				FromAddr:  "sender@example.com",
				ToAddr:    recipient,
				MessageID: fmt.Sprintf("<suppress-%d@example.com>", tc.smtpCode),
				Status:    relaystore.MsgQueued,
				CreatedAt: time.Now().UTC(),
			})
			if err != nil {
				t.Fatalf("InsertMessage: %v", err)
			}
			before := testutil.ToFloat64(h.metrics.SuppressionsRecorded.WithLabelValues("bounce"))

			h.Handle(relay.DeliveryResult{
				EntryID: entryID, MemberDID: did,
				Recipient: recipient,
				Status:    "bounced", SMTPCode: tc.smtpCode,
				Error: tc.errText,
			})

			sup, err := store.IsSuppressed(ctx, did, recipient)
			if err != nil {
				t.Fatalf("IsSuppressed: %v", err)
			}
			if sup != tc.wantSuppressed {
				t.Errorf("IsSuppressed = %v, want %v", sup, tc.wantSuppressed)
			}
			wantDelta := 0.0
			if tc.wantSuppressed {
				wantDelta = 1
			}
			if got := testutil.ToFloat64(h.metrics.SuppressionsRecorded.WithLabelValues("bounce")) - before; got != wantDelta {
				t.Errorf("suppressions_recorded{source=bounce} delta = %v, want %v", got, wantDelta)
			}
			if tc.wantSuppressed {
				rows, err := store.ListSuppressions(ctx, did)
				if err != nil || len(rows) != 1 {
					t.Fatalf("ListSuppressions = %d rows, err=%v, want 1 row", len(rows), err)
				}
				if rows[0].Source != relaystore.SuppressionSourceBounce {
					t.Errorf("source = %q, want %q", rows[0].Source, relaystore.SuppressionSourceBounce)
				}
			}
		})
	}
}

func TestHandle_UncertainDeliveryDoesNotAffectReputation(t *testing.T) {
	h, store := newHandlerForTest(t)
	sentinel := &recordingBounceSentinel{}
	h.sentinel = sentinel
	ctx := context.Background()
	const did = "did:plc:uncertainreputationtest"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	h.webhookEmitter = webhooks.NewEmitter(store)
	for _, filter := range []string{"*", ""} {
		secret, err := relaystore.NewWebhookSecret()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CreateWebhookEndpoint(ctx, &relaystore.WebhookEndpoint{MemberDID: did, URL: "https://example.test/hook", Secret: secret, EventFilter: filter, Active: relaystore.WebhookEndpointActive}); err != nil {
			t.Fatal(err)
		}
	}
	entryID, err := store.InsertMessage(ctx, &relaystore.Message{
		MemberDID: did,
		FromAddr:  "sender@member.example",
		ToAddr:    "migrated@example.com",
		MessageID: "<uncertain@member.example>",
		Status:    relaystore.MsgQueued,
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}

	hardBefore := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard"))
	softBefore := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("soft"))
	h.Handle(relay.DeliveryResult{
		EntryID: entryID, MemberDID: did,
		Recipient: "migrated@example.com",
		Status:    relay.DeliveryStatusUncertain, SMTPCode: 0,
		Error: "SMTP acceptance unknown",
	})

	msg, err := store.GetMessage(ctx, entryID)
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if msg.Status != "delivery_unknown" {
		t.Errorf("message status = %q, want %q", msg.Status, "delivery_unknown")
	}
	if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("hard")) - hardBefore; got != 0 {
		t.Errorf("hard bounce metric delta = %v, want 0", got)
	}
	if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues("soft")) - softBefore; got != 0 {
		t.Errorf("soft bounce metric delta = %v, want 0", got)
	}
	if sentinel.calls != 0 {
		t.Error("uncertainty reached sender reputation")
	}
	rows, err := store.ListBounces(ctx, relaystore.BounceListFilter{MemberDID: did, Limit: 10})
	if err != nil {
		t.Fatalf("ListBounces: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("feedback rows = %d, want 0", len(rows))
	}
	deliveries, err := store.ListWebhookDeliveries(ctx, did, 0, 10, 0)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("unknown webhook deliveries = %d %v", len(deliveries), err)
	}
	var payload webhooks.Payload
	if err := json.Unmarshal(deliveries[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Type != relaystore.WebhookEventMessageDeliveryUnknown || payload.Data["status"] != relaystore.MsgDeliveryUnknown {
		t.Errorf("unknown payload = %+v", payload)
	}

}

func TestHandle_OperatorUncertainDeliveryDoesNotCountBounce(t *testing.T) {
	h, _ := newHandlerForTest(t)
	recipient := "seed@example.test"
	h.Handle(relay.DeliveryResult{MemberDID: "did:operator:uncertain", Recipient: recipient, Status: relay.DeliveryStatusUncertain, Error: "SMTP acceptance unknown"})
	for _, kind := range []string{"hard", "soft"} {
		if got := testutil.ToFloat64(h.metrics.BouncesTotal.WithLabelValues(kind)); got != 0 {
			t.Errorf("%s bounces = %v, want zero", kind, got)
		}
	}
	if h.warmupBreaker.IsOpen(recipient) {
		t.Error("uncertain reply opened the recipient bounce circuit")
	}
}
