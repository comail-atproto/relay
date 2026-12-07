// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/webhooks"

	"github.com/emersion/go-smtp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestSMTPCheckRejectsWhenLabelerIsDisabled(t *testing.T) {
	const domain = "sender.example.test"
	handler := newPauseTestHandler(t, func(context.Context, string) (bool, string, error) {
		return false, "", nil
	})
	handler.labelChecker = relay.NewLabelChecker("", nil)
	err := handler.Check(t.Context(), warmedPauseMember(domain), "a@"+domain, "b@dest.test")
	if err == nil || !strings.HasPrefix(err.Error(), "451 ") || !strings.Contains(err.Error(), "label verification unavailable") {
		t.Fatalf("Check = %v, want temporary Labeler unavailability", err)
	}
	if depth := handler.queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0", depth)
	}
}

func TestDomainPauseGateQueuesDeduplicatedMemberHealthWebhook(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	secret, err := relaystore.NewWebhookSecret()
	if err != nil {
		t.Fatalf("NewWebhookSecret: %v", err)
	}
	if _, err := store.CreateWebhookEndpoint(context.Background(), &relaystore.WebhookEndpoint{
		MemberDID: "did:plc:submissionhealth", URL: "https://example.com/hook",
		Secret: secret, EventFilter: "*", Active: relaystore.WebhookEndpointActive,
	}); err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}

	h := &submissionHandler{
		memberHealth: webhooks.NewMemberHealthNotifier(webhooks.NewEmitter(store)),
		domainPauseCheck: func(context.Context, string) (bool, string, error) {
			return true, "bounce threshold", nil
		},
	}
	for i := 0; i < 3; i++ {
		if err := h.domainPausedErr(context.Background(), "did:plc:submissionhealth", "paused.example"); err == nil {
			t.Fatal("domainPausedErr returned nil")
		}
	}

	deliveries, err := store.ListWebhookDeliveries(context.Background(), "did:plc:submissionhealth", 0, 10, 0)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("deliveries = %d, want one hourly notification", len(deliveries))
	}
	var payload webhooks.Payload
	if err := json.Unmarshal(deliveries[0].Payload, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payload.Type != relaystore.WebhookEventSubmissionRejected || payload.Data["reasonCode"] != webhooks.ReasonDomainPaused {
		t.Errorf("payload = %+v", payload)
	}
}

func TestOspreyAuthLookupHasNoAlertSideEffectsBeforeCredentialValidation(t *testing.T) {
	rig := newSendAPITestRig(t)
	rig.h.cfg.PublicBaseURL = "https://staging.example.test/relay/"
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"labels":{"auto_suspended":{"status":1}}}`))
	}))
	t.Cleanup(ospreyAPI.Close)

	rig.h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, &http.Client{Timeout: time.Second})
	rig.h.metrics = relay.NewMetrics(prometheus.NewRegistry())
	rig.h.memberHealth = webhooks.NewMemberHealthNotifier(webhooks.NewEmitter(rig.store))
	secret, err := relaystore.NewWebhookSecret()
	if err != nil {
		t.Fatalf("NewWebhookSecret: %v", err)
	}
	if _, err := rig.store.CreateWebhookEndpoint(t.Context(), &relaystore.WebhookEndpoint{
		MemberDID: rig.did, URL: "https://example.com/hook", Secret: secret,
		EventFilter: "*", Active: relaystore.WebhookEndpointActive,
	}); err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}

	if _, err = rig.h.Lookup(t.Context(), rig.did); err != nil {
		t.Fatalf("pre-auth Lookup error = %v, want side-effect-free member data", err)
	}
	deliveries, err := rig.store.ListWebhookDeliveries(t.Context(), rig.did, 0, 10, 0)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(deliveries) != 0 {
		t.Fatalf("pre-auth deliveries = %d, want 0", len(deliveries))
	}
	if got := testutil.ToFloat64(rig.h.metrics.MessagesRejected.WithLabelValues("osprey_label_suspended")); got != 0 {
		t.Fatalf("pre-auth monitored rejections = %v, want 0", got)
	}

	_, err = rig.h.LookupAccountClass(t.Context(), rig.did)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 535 {
		t.Fatalf("LookupAccountClass error = %v, want SMTP 535 policy rejection", err)
	}
	if !strings.Contains(smtpErr.Message, "https://staging.example.test/relay/member/status") {
		t.Fatalf("LookupAccountClass message = %q, want deployment-local status URL", smtpErr.Message)
	}
	if strings.Contains(smtpErr.Message, "smtp.atmos.email") {
		t.Fatalf("LookupAccountClass message leaked production status URL: %q", smtpErr.Message)
	}
	deliveries, err = rig.store.ListWebhookDeliveries(t.Context(), rig.did, 0, 10, 0)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries after authenticated check: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("authenticated deliveries = %d, want 1", len(deliveries))
	}
	if got := testutil.ToFloat64(rig.h.metrics.MessagesRejected.WithLabelValues("osprey_label_suspended")); got != 1 {
		t.Fatalf("authenticated monitored rejections = %v, want 1", got)
	}
}
