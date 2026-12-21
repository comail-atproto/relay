// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/segmentio/kafka-go"
)

// sampleRelayAttempt is a real osprey.execution_results message captured
// via `docker run --rm --network host confluentinc/cp-kafka:7.4.0
// kafka-console-consumer --bootstrap-server kafka-broker.internal:9092
// --topic osprey.execution_results --max-messages 1 --from-beginning`.
//
// Kept as a raw string so the decoder is tested against production shape,
// not a struct we reshaped to match the current code.
const sampleRelayAttempt = `{"__action_id": 1, "__timestamp": "2026-04-13T23:59:14+00:00", "__error_count": 5, "__entity_label_mutations": ["SenderDID/trusted_sender/1"], "ActionName": "relay_attempt", "SenderDID": "did:plc:goodsenderaaaaaaaaaa", "SenderDomain": "trusted.example.com", "RecipientDomain": null, "EventType": "relay_attempt", "RecipientCount": 1, "BounceRate": null, "SendCount": 105, "MemberAgeDays": 30, "SMTPCode": null, "DeliveryStatus": null, "RejectReason": null, "BulkMessage": false, "HighBounceRate": null, "CriticalBounceRate": null, "WarmingMember": false, "HardBounce": null, "SoftBounce": null, "RateLimitRejection": null, "EstablishedLowBounce": true}`

const sampleDeliveryResult = `{"__action_id": 2, "__timestamp": "2026-04-13T23:59:14+00:00", "__error_count": 5, "ActionName": "delivery_result", "SenderDID": "did:plc:goodsenderaaaaaaaaaa", "SenderDomain": "trusted.example.com", "RecipientDomain": "gmail.com", "EventType": "delivery_result", "RecipientCount": null, "BounceRate": null, "SendCount": null, "MemberAgeDays": null, "SMTPCode": 250, "DeliveryStatus": "sent", "RejectReason": null, "BulkMessage": null, "HighBounceRate": null, "CriticalBounceRate": null, "WarmingMember": null, "HardBounce": false, "SoftBounce": false, "RateLimitRejection": null, "EstablishedLowBounce": null}`

const sampleRelayRejected = `{"__action_id": 27, "__timestamp": "2026-04-17T00:24:43+00:00", "__error_count": 0, "ActionName": "relay_rejected", "SenderDID": "did:plc:spammeraaaaaaaaaaaaa", "SenderDomain": "spam.example.com", "RecipientDomain": null, "EventType": "relay_rejected", "RecipientCount": null, "BounceRate": null, "SendCount": null, "MemberAgeDays": null, "SMTPCode": null, "DeliveryStatus": null, "RejectReason": "rate_limit: hourly limit exceeded", "RateLimitRejection": false}`

const sampleVerdictEvent = `{"__action_id": 204, "__timestamp": "2026-04-14T00:55:49+00:00", "__error_count": 4, "__entity_label_mutations": ["SenderDID/high_bouncer/1", "SenderDID/auto_suspended/1", "RecipientDomain/high_bounce_destination/1"], "__verdicts": ["reject"], "ActionName": "delivery_result", "SenderDID": "did:plc:badbounceraaaaaaaaaa", "SenderDomain": "sketchy.example.com", "RecipientDomain": "yahoo.com", "EventType": "delivery_result", "SMTPCode": 550, "DeliveryStatus": "bounced"}`

const sampleFractionalTimestamp = `{"__action_id": 1, "__timestamp": "2026-04-15T04:46:59.679092+00:00", "ActionName": "relay_attempt", "SenderDID": "did:plc:aaaaaaaaaaaaaaaapzz3wod5", "SenderDomain": "comail.org", "EventType": "relay_attempt"}`

func TestDecodeOspreyMessageRelayAttempt(t *testing.T) {
	msg := kafka.Message{Value: []byte(sampleRelayAttempt), Offset: 42}
	evt, err := decodeOspreyMessage(msg)
	if err != nil {
		t.Fatalf("decodeOspreyMessage: %v", err)
	}
	if evt.ActionID != 1 {
		t.Errorf("ActionID = %d, want 1", evt.ActionID)
	}
	if evt.KafkaOffset != 42 {
		t.Errorf("KafkaOffset = %d, want 42", evt.KafkaOffset)
	}
	if evt.ActionName != "relay_attempt" {
		t.Errorf("ActionName = %q, want relay_attempt", evt.ActionName)
	}
	if evt.SenderDID != "did:plc:goodsenderaaaaaaaaaa" {
		t.Errorf("SenderDID = %q", evt.SenderDID)
	}
	if evt.SenderDomain != "trusted.example.com" {
		t.Errorf("SenderDomain = %q", evt.SenderDomain)
	}
	if evt.SMTPCode != nil {
		t.Errorf("SMTPCode = %v, want nil (Osprey emits null for non-delivery events)", evt.SMTPCode)
	}
	if len(evt.LabelsApplied) != 1 || evt.LabelsApplied[0] != "SenderDID/trusted_sender/1" {
		t.Errorf("LabelsApplied = %v", evt.LabelsApplied)
	}
	wantTS, _ := time.Parse(time.RFC3339, "2026-04-13T23:59:14Z")
	if !evt.EventTimestamp.Equal(wantTS) {
		t.Errorf("EventTimestamp = %v, want %v", evt.EventTimestamp, wantTS)
	}
	if evt.Raw != sampleRelayAttempt {
		t.Errorf("Raw mismatch — should preserve full JSON verbatim")
	}
}

func TestDecodeOspreyMessageDeliveryResult(t *testing.T) {
	msg := kafka.Message{Value: []byte(sampleDeliveryResult), Offset: 100}
	evt, err := decodeOspreyMessage(msg)
	if err != nil {
		t.Fatalf("decodeOspreyMessage: %v", err)
	}
	if evt.ActionName != "delivery_result" {
		t.Errorf("ActionName = %q", evt.ActionName)
	}
	if evt.SMTPCode == nil || *evt.SMTPCode != 250 {
		t.Errorf("SMTPCode = %v, want 250", evt.SMTPCode)
	}
	if evt.DeliveryStatus != "sent" {
		t.Errorf("DeliveryStatus = %q, want sent", evt.DeliveryStatus)
	}
	if evt.RecipientDomain != "gmail.com" {
		t.Errorf("RecipientDomain = %q, want gmail.com", evt.RecipientDomain)
	}
}

func TestDecodeOspreyMessageRejected(t *testing.T) {
	msg := kafka.Message{Value: []byte(sampleRelayRejected), Offset: 27}
	evt, err := decodeOspreyMessage(msg)
	if err != nil {
		t.Fatalf("decodeOspreyMessage: %v", err)
	}
	if evt.RejectReason != "rate_limit: hourly limit exceeded" {
		t.Errorf("RejectReason = %q", evt.RejectReason)
	}
}

func TestDecodeOspreyMessageVerdicts(t *testing.T) {
	msg := kafka.Message{Value: []byte(sampleVerdictEvent), Offset: 204}
	evt, err := decodeOspreyMessage(msg)
	if err != nil {
		t.Fatalf("decodeOspreyMessage: %v", err)
	}
	if len(evt.Verdicts) != 1 || evt.Verdicts[0] != "reject" {
		t.Errorf("Verdicts = %v, want [reject]", evt.Verdicts)
	}
	if len(evt.LabelsApplied) != 3 {
		t.Errorf("LabelsApplied = %v, want 3 entries", evt.LabelsApplied)
	}
}

func TestDecodeOspreyMessageFractionalTimestamp(t *testing.T) {
	msg := kafka.Message{Value: []byte(sampleFractionalTimestamp), Offset: 1}
	evt, err := decodeOspreyMessage(msg)
	if err != nil {
		t.Fatalf("decodeOspreyMessage: %v", err)
	}
	// Micro-precision should be preserved.
	wantTS, _ := time.Parse(time.RFC3339Nano, "2026-04-15T04:46:59.679092Z")
	if !evt.EventTimestamp.Equal(wantTS) {
		t.Errorf("EventTimestamp = %v, want %v", evt.EventTimestamp, wantTS)
	}
}

func TestDecodeOspreyMessageContentFingerprint(t *testing.T) {
	// Osprey echoes the ContentFingerprint field verbatim on relay_attempt
	// events. The consumer must preserve it so the relay-local store can
	// index cross-sender correlations.
	msg := kafka.Message{
		Value: []byte(`{"__action_id": 5, "__timestamp": "2026-04-18T00:00:00+00:00",
			"ActionName": "relay_attempt", "EventType": "relay_attempt",
			"SenderDID": "did:plc:x", "SenderDomain": "example.com",
			"ContentFingerprint": "deadbeefcafef00d1234567890abcdef1234567890abcdef1234567890abcdef"}`),
		Offset: 5,
	}
	evt, err := decodeOspreyMessage(msg)
	if err != nil {
		t.Fatalf("decodeOspreyMessage: %v", err)
	}
	if evt.ContentFingerprint != "deadbeefcafef00d1234567890abcdef1234567890abcdef1234567890abcdef" {
		t.Errorf("ContentFingerprint = %q, want round-tripped value", evt.ContentFingerprint)
	}
}

func TestDecodeOspreyMessageRejectsMalformed(t *testing.T) {
	_, err := decodeOspreyMessage(kafka.Message{Value: []byte(`not json`), Offset: 1})
	if err == nil {
		t.Fatal("want error for malformed JSON")
	}
}

func TestDecodeOspreyMessageRejectsMissingActionName(t *testing.T) {
	_, err := decodeOspreyMessage(kafka.Message{
		Value:  []byte(`{"__timestamp": "2026-04-13T23:59:14+00:00"}`),
		Offset: 1,
	})
	if err == nil {
		t.Fatal("want error when ActionName is empty")
	}
}

func TestDecodeOspreyMessageRejectsInvalidDID(t *testing.T) {
	_, err := decodeOspreyMessage(kafka.Message{
		Value:  []byte(`{"__action_id":1,"__timestamp":"2026-04-13T23:59:14+00:00","ActionName":"relay_attempt","SenderDID":"not-a-did"}`),
		Offset: 1,
	})
	if err == nil {
		t.Fatal("want error for SenderDID without did: prefix")
	}
}

func TestDecodeOspreyMessageAllowsEmptyDID(t *testing.T) {
	_, err := decodeOspreyMessage(kafka.Message{
		Value:  []byte(`{"__action_id":1,"__timestamp":"2026-04-13T23:59:14+00:00","ActionName":"relay_attempt","SenderDID":""}`),
		Offset: 1,
	})
	if err != nil {
		t.Fatalf("empty SenderDID should be allowed: %v", err)
	}
}

func TestConsumerSkipsOversizeMessages(t *testing.T) {
	store := newMemStore(t)

	oversized := make([]byte, maxOspreyMessageBytes+1)
	for i := range oversized {
		oversized[i] = 'x'
	}

	reader := &fakeReader{messages: []kafka.Message{
		{Value: oversized, Offset: 1},
		{Value: []byte(sampleRelayAttempt), Offset: 2},
	}}

	c := newOspreyEventConsumerWithReader(reader, store)
	if err := c.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	events, err := store.ListRelayEvents(context.Background(), relaystore.ListRelayEventsFilter{})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("want 1 event (oversize skipped), got %d", len(events))
	}
}

// --- Consumer integration (with a fake reader) ---

// fakeReader replays a fixed batch of messages then returns io.EOF.
type fakeReader struct {
	messages  []kafka.Message
	pos       int
	closed    bool
	committed []int64
}

type recordingPolicyTransitionNotifier struct {
	transitions []PolicyTransition
	failures    int
}

func (r *recordingPolicyTransitionNotifier) NotifyPolicyTransition(_ context.Context, transition PolicyTransition) error {
	r.transitions = append(r.transitions, transition)
	if r.failures > 0 {
		r.failures--
		return errors.New("outbox unavailable")
	}
	return nil
}

type fakePolicyMutationProjector struct {
	labels              map[string]struct{}
	known               bool
	afterApply          func()
	beforeAuthoritative func()
	authoritativePolicy *LabelPolicy
}

type policyContextSpyStore struct {
	*relaystore.Store
	context *relaystore.MemberPolicyContext
	err     error
	calls   int
}

func (s *policyContextSpyStore) GetMemberPolicyContext(context.Context, string, string) (*relaystore.MemberPolicyContext, error) {
	s.calls++
	return s.context, s.err
}

func (p *fakePolicyMutationProjector) ApplyPolicyMutation(_ string, label string, active bool, _ PolicyMutationPosition) (*LabelPolicy, bool, bool, error) {
	if p.labels == nil {
		p.labels = make(map[string]struct{})
	}
	if active {
		p.labels[label] = struct{}{}
	} else {
		delete(p.labels, label)
	}
	if p.afterApply != nil {
		p.afterApply()
	}
	return policyFromLabels(p.labels), p.known, true, nil
}

func (p *fakePolicyMutationProjector) GetPolicyAuthoritative(context.Context, string) (*LabelPolicy, error) {
	if p.beforeAuthoritative != nil {
		p.beforeAuthoritative()
	}
	if p.authoritativePolicy != nil {
		return p.authoritativePolicy, nil
	}
	return policyFromLabels(p.labels), nil
}

func TestConsumerNotifiesEffectivePolicyTransitionsAfterDurableInsert(t *testing.T) {
	store := newMemStore(t)
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: "did:plc:badbounceraaaaaaaaaa", Status: relaystore.StatusActive,
		AccountClass: relaystore.AccountClassStandard, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	recorder := &recordingPolicyTransitionNotifier{}
	projector := &fakePolicyMutationProjector{known: true}
	reader := &fakeReader{messages: []kafka.Message{
		{Offset: 204, Value: []byte(sampleVerdictEvent)},
		{Offset: 205, Value: []byte(`{"__action_id":205,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/0","SenderDID/high_bouncer/0"],"ActionName":"delivery_result","SenderDID":"did:plc:badbounceraaaaaaaaaa","SenderDomain":"sketchy.example.com"}`)},
	}}

	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(projector))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if len(recorder.transitions) != 2 {
		t.Fatalf("policy transitions = %d, want apply+clear for enforcing label only: %+v", len(recorder.transitions), recorder.transitions)
	}
	if got := recorder.transitions[0]; got.Label != "auto_suspended" || !got.Active || !got.SendingBlocked || !got.PolicyStateKnown || got.SourceID != "osprey:204:204:1" {
		t.Errorf("applied transition = %+v", got)
	}
	if got := recorder.transitions[1]; got.Label != "auto_suspended" || got.Active || got.SourceID != "osprey:205:205:0" {
		t.Errorf("cleared transition = %+v", got)
	}
}

func TestConsumerDoesNotLoadMemberPolicyForUnrelatedEvent(t *testing.T) {
	store := newMemStore(t)
	spy := &policyContextSpyStore{Store: store, err: errors.New("unrelated encrypted member data is corrupt")}
	consumer := newOspreyEventConsumerWithReader(&fakeReader{}, spy,
		WithPolicyTransitionNotifier(&recordingPolicyTransitionNotifier{}))

	if _, err := consumer.processMessage(context.Background(), kafka.Message{
		Offset: 212,
		Value:  []byte(sampleDeliveryResult),
	}); err != nil {
		t.Fatalf("unrelated delivery event must remain acknowledgeable: %v", err)
	}
	if spy.calls != 0 {
		t.Fatalf("member policy context loaded %d times for an event without policy mutations", spy.calls)
	}
}

type policyTestTransport func(*http.Request) (*http.Response, error)

func (f policyTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConsumerProjectsContentSprayAndComplaintApplyAndClear(t *testing.T) {
	for _, label := range []string{"content_spray_extreme", "complaint_received"} {
		for _, class := range []string{relaystore.AccountClassStandard, relaystore.AccountClassEnterprise} {
			t.Run(label+"/"+class, func(t *testing.T) {
				store := newMemStore(t)
				const did = "did:plc:newpolicy"
				if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
					DID: did, Status: relaystore.StatusActive, AccountClass: class,
					CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
				}); err != nil {
					t.Fatal(err)
				}
				var active atomic.Bool
				client := &http.Client{Transport: policyTestTransport(func(*http.Request) (*http.Response, error) {
					body := `{"labels":{}}`
					if active.Load() {
						body = fmt.Sprintf(`{"labels":{%q:{"status":1}}}`, label)
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				enforcer := NewOspreyEnforcer("http://osprey.invalid", client)
				if _, err := enforcer.GetPolicy(t.Context(), did); err != nil {
					t.Fatal(err)
				}
				recorder := &recordingPolicyTransitionNotifier{}
				consumer := newOspreyEventConsumerWithReader(&fakeReader{}, store,
					WithPolicyMutationProjector(enforcer), WithPolicyTransitionNotifier(recorder))
				for i, status := range []int{1, 0} {
					active.Store(status == 1)
					msg := kafka.Message{Offset: int64(i + 1), Value: []byte(fmt.Sprintf(
						`{"__action_id":%d,"__timestamp":"2026-12-01T12:00:00Z","__entity_label_mutations":["SenderDID/%s/%d"],"ActionName":"relay_attempt","SenderDID":%q}`,
						i+1, label, status, did))}
					if _, err := consumer.processMessage(t.Context(), msg); err != nil {
						t.Fatal(err)
					}
					entry := enforcer.cache[did]
					_, applied := entry.activeLabels[label]
					if applied != (status == 1) || (status == 1 && entry.complete) {
						t.Fatalf("mutation did not update and invalidate the cache: %+v", entry)
					}
					policy, err := enforcer.GetPolicy(t.Context(), did)
					if err != nil {
						t.Fatal(err)
					}
					wantBlocked := status == 1 && label == "content_spray_extreme" && class != relaystore.AccountClassEnterprise
					if PolicyBlocksAccount(policy, class) != wantBlocked {
						t.Fatalf("policy after status %d = %+v, want blocked=%v", status, policy, wantBlocked)
					}
					if label == "complaint_received" && policy.ComplaintReceived != (status == 1) {
						t.Fatalf("Inbox complaint policy after status %d = %+v", status, policy)
					}
					if len(recorder.transitions) != i+1 {
						t.Fatalf("transitions = %+v, want apply and clear", recorder.transitions)
					}
					got := recorder.transitions[i]
					if got.Label != label || got.Active != (status == 1) || got.SendingBlocked != wantBlocked || !got.PolicyStateKnown {
						t.Fatalf("transition = %+v, want blocked=%v", got, wantBlocked)
					}
				}
			})
		}
	}
}

func TestConsumerProjectsInboxPolicyWithoutBuildersAccount(t *testing.T) {
	for _, label := range []string{"content_spray_extreme", "complaint_received"} {
		t.Run(label, func(t *testing.T) {
			store := newMemStore(t)
			const did = "did:plc:inboxonly"
			enforcer := NewOspreyEnforcer("http://unused.invalid", nil)
			enforcer.cache[did] = &ospreyEntry{activeLabels: map[string]struct{}{}, fetchedAt: time.Now(), complete: true}
			recorder := &recordingPolicyTransitionNotifier{}
			consumer := newOspreyEventConsumerWithReader(&fakeReader{}, store, WithPolicyMutationProjector(enforcer), WithPolicyTransitionNotifier(recorder))
			for i, status := range []int{1, 0} {
				msg := kafka.Message{Offset: int64(i + 1), Value: []byte(fmt.Sprintf(
					`{"__action_id":%d,"__timestamp":"2026-12-01T12:00:00Z","__entity_label_mutations":["SenderDID/%s/%d"],"ActionName":"relay_attempt","SenderDID":%q,"SenderDomain":"comail.at"}`,
					i+1, label, status, did))}
				if _, err := consumer.processMessage(t.Context(), msg); err != nil {
					t.Fatal(err)
				}
				entry := enforcer.cache[did]
				_, active := entry.activeLabels[label]
				if active != (status == 1) || entry.complete {
					t.Fatalf("Inbox mutation did not update and invalidate the cache: %+v", entry)
				}
			}
			if len(recorder.transitions) != 0 {
				t.Fatalf("Inbox-only sender got Builders webhooks: %+v", recorder.transitions)
			}
		})
	}
}

func TestConsumerAppliesEnterpriseDomainSprayExceptionToPolicyTransition(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:enterpriseaaaaaaaaaaaaaa"
	const domain = "enterprise.example"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassEnterprise,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
		DID: did, Domain: domain, CreatedAt: now, APIKeyHash: []byte("hash"),
		DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	recorder := &recordingPolicyTransitionNotifier{}
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 206,
		Value:  []byte(`{"__action_id":206,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/domain_spray_suspended/1"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"` + domain + `"}`),
	}}}

	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder),
		WithPolicyMutationProjector(&fakePolicyMutationProjector{known: true}))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(recorder.transitions) != 1 {
		t.Fatalf("transitions = %+v", recorder.transitions)
	}
	got := recorder.transitions[0]
	if got.AccountClass != relaystore.AccountClassEnterprise || got.SendingBlocked || !got.PolicyStateKnown {
		t.Errorf("transition = %+v, want enterprise non-blocking policy", got)
	}
}

func TestConsumerPolicyClearDoesNotClaimRestorationWhileAnotherGateRemains(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:overlappingpolicyyyyyyyy"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	recorder := &recordingPolicyTransitionNotifier{}
	projector := &fakePolicyMutationProjector{known: true, labels: map[string]struct{}{
		"auto_suspended":         {},
		"domain_spray_suspended": {},
	}}
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 207,
		Value:  []byte(`{"__action_id":207,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/0"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"overlap.example"}`),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(projector))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(recorder.transitions) != 1 {
		t.Fatalf("transitions = %+v", recorder.transitions)
	}
	got := recorder.transitions[0]
	if !got.PolicyStateKnown || !got.SendingBlocked || got.Active {
		t.Fatalf("clear transition = %+v, want known policy still blocked", got)
	}
}

func TestConsumerRevalidatesLaggedPolicyClearBeforeClaimingRestoration(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:laggedpolicyclearxxxxx"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	var requests atomic.Int64
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"labels":{"auto_suspended":{"status":1}}}`))
	}))
	t.Cleanup(ospreyAPI.Close)

	// The live snapshot already includes a clear followed by a reapply, while
	// this consumer is still processing the older clear event.
	enforcer := NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client())
	enforcer.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{"auto_suspended": {}}, fetchedAt: time.Now().UTC(), complete: true,
	}
	recorder := &recordingPolicyTransitionNotifier{}
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 10,
		Value:  []byte(`{"__action_id":10,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/0"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"lagged.example"}`),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(enforcer))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(recorder.transitions) != 1 {
		t.Fatalf("transitions = %+v, want one clear observation", recorder.transitions)
	}
	got := recorder.transitions[0]
	if got.Active || !got.PolicyStateKnown || !got.SendingBlocked {
		t.Fatalf("lagged clear transition = %+v, want authoritative sending_still_blocked state", got)
	}
	if gotRequests := requests.Load(); gotRequests != 1 {
		t.Fatalf("authoritative Osprey requests = %d, want 1 before clear notification", gotRequests)
	}
}

func TestConsumerPolicyClearReloadsRelayStateAfterAuthoritativeQuery(t *testing.T) {
	tests := []struct {
		name                string
		initialAccountClass string
		authoritativePolicy *LabelPolicy
		mutate              func(*testing.T, *relaystore.Store, string, string)
	}{
		{
			name:                "account suspended",
			initialAccountClass: relaystore.AccountClassStandard,
			mutate: func(t *testing.T, store *relaystore.Store, did, _ string) {
				if err := relaystoretest.UpdateMemberStatus(t.Context(), store, did, relaystore.StatusSuspended, "concurrent suspension"); err != nil {
					t.Fatalf("UpdateMemberStatus: %v", err)
				}
			},
		},
		{
			name:                "deletion requested",
			initialAccountClass: relaystore.AccountClassStandard,
			mutate: func(t *testing.T, store *relaystore.Store, did, _ string) {
				if _, err := relaystoretest.CreateDeletionRequest(t.Context(), store, did, "member request", time.Now().UTC(), 24*time.Hour); err != nil {
					t.Fatalf("CreateDeletionRequest: %v", err)
				}
			},
		},
		{
			name:                "domain paused",
			initialAccountClass: relaystore.AccountClassStandard,
			mutate: func(t *testing.T, store *relaystore.Store, _, domain string) {
				if err := store.PauseDomain(t.Context(), domain, "concurrent reputation pause"); err != nil {
					t.Fatalf("PauseDomain: %v", err)
				}
			},
		},
		{
			name:                "enterprise exception revoked",
			initialAccountClass: relaystore.AccountClassEnterprise,
			authoritativePolicy: &LabelPolicy{DomainSpraySuspended: true, HourlyLimitMultiplier: 1},
			mutate: func(t *testing.T, store *relaystore.Store, did, _ string) {
				if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), store, did, relaystore.AccountClassStandard, "test", "test", "revoke exception"); err != nil {
					t.Fatalf("SetMemberAccountClassAudited: %v", err)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemStore(t)
			const did = "did:plc:policyclearreloadxxxxxx"
			const domain = "policy-clear-reload.example"
			now := time.Now().UTC()
			if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
				DID: did, Status: relaystore.StatusActive, AccountClass: tc.initialAccountClass,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatalf("InsertMember: %v", err)
			}
			if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
				DID: did, Domain: domain, CreatedAt: now, APIKeyHash: []byte("hash"),
				DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
			}); err != nil {
				t.Fatalf("InsertMemberDomain: %v", err)
			}

			recorder := &recordingPolicyTransitionNotifier{}
			projector := &fakePolicyMutationProjector{
				known: true,
				labels: map[string]struct{}{
					"auto_suspended": {},
				},
				authoritativePolicy: tc.authoritativePolicy,
			}
			projector.beforeAuthoritative = func() { tc.mutate(t, store, did, domain) }
			consumer := newOspreyEventConsumerWithReader(&fakeReader{}, store,
				WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(projector))

			err := consumer.notifyPolicyTransitions(t.Context(), &relaystore.RelayEvent{
				ActionID: 300, KafkaOffset: 300, ActionName: "relay_attempt",
				SenderDID: did, SenderDomain: domain, EventTimestamp: now,
				LabelsApplied: []string{"SenderDID/auto_suspended/0"},
			})
			if err != nil {
				t.Fatalf("notifyPolicyTransitions: %v", err)
			}
			if len(recorder.transitions) != 1 {
				t.Fatalf("transitions = %+v, want one", recorder.transitions)
			}
			got := recorder.transitions[0]
			if !got.PolicyStateKnown || !got.SendingBlocked {
				t.Fatalf("transition = %+v, want known blocked state after concurrent %s", got, tc.name)
			}
			if tc.name == "enterprise exception revoked" && got.AccountClass != relaystore.AccountClassStandard {
				t.Fatalf("AccountClass = %q, want freshly reloaded standard", got.AccountClass)
			}
		})
	}
}

func TestConsumerPolicyApplyReloadsRelayStateBeforeClaimingPermissiveState(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, *relaystore.Store, string, string)
	}{
		{
			name: "account suspended",
			mutate: func(t *testing.T, store *relaystore.Store, did, _ string) {
				if err := relaystoretest.UpdateMemberStatus(t.Context(), store, did, relaystore.StatusSuspended, "concurrent suspension"); err != nil {
					t.Fatalf("UpdateMemberStatus: %v", err)
				}
			},
		},
		{
			name: "deletion requested",
			mutate: func(t *testing.T, store *relaystore.Store, did, _ string) {
				if _, err := relaystoretest.CreateDeletionRequest(t.Context(), store, did, "member request", time.Now().UTC(), 24*time.Hour); err != nil {
					t.Fatalf("CreateDeletionRequest: %v", err)
				}
			},
		},
		{
			name: "domain paused",
			mutate: func(t *testing.T, store *relaystore.Store, _, domain string) {
				if err := store.PauseDomain(t.Context(), domain, "concurrent reputation pause"); err != nil {
					t.Fatalf("PauseDomain: %v", err)
				}
			},
		},
		{
			name: "enterprise exception revoked",
			mutate: func(t *testing.T, store *relaystore.Store, did, _ string) {
				if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), store, did, relaystore.AccountClassStandard, "test", "test", "revoke exception"); err != nil {
					t.Fatalf("SetMemberAccountClassAudited: %v", err)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemStore(t)
			const did = "did:plc:policyapplyreloadxxxxxx"
			const domain = "policy-apply-reload.example"
			now := time.Now().UTC()
			if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
				DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassEnterprise,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatalf("InsertMember: %v", err)
			}
			if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
				DID: did, Domain: domain, CreatedAt: now, APIKeyHash: []byte("hash"),
				DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
			}); err != nil {
				t.Fatalf("InsertMemberDomain: %v", err)
			}

			recorder := &recordingPolicyTransitionNotifier{}
			projector := &fakePolicyMutationProjector{known: true}
			projector.afterApply = func() { tc.mutate(t, store, did, domain) }
			consumer := newOspreyEventConsumerWithReader(&fakeReader{}, store,
				WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(projector))

			err := consumer.notifyPolicyTransitions(t.Context(), &relaystore.RelayEvent{
				ActionID: 301, KafkaOffset: 301, ActionName: "relay_attempt",
				SenderDID: did, SenderDomain: domain, EventTimestamp: now,
				LabelsApplied: []string{"SenderDID/domain_spray_suspended/1"},
			})
			if err != nil {
				t.Fatalf("notifyPolicyTransitions: %v", err)
			}
			if len(recorder.transitions) != 1 {
				t.Fatalf("transitions = %+v, want one", recorder.transitions)
			}
			got := recorder.transitions[0]
			if !got.PolicyStateKnown || !got.SendingBlocked {
				t.Fatalf("transition = %+v, want known blocked state after concurrent %s", got, tc.name)
			}
			if tc.name == "enterprise exception revoked" && got.AccountClass != relaystore.AccountClassStandard {
				t.Fatalf("AccountClass = %q, want freshly reloaded standard", got.AccountClass)
			}
		})
	}
}

func TestConsumerRevalidatesLaggedModifierClearBeforeClaimingRestoration(t *testing.T) {
	for _, tc := range []struct {
		name           string
		label          string
		response       string
		wantMultiplier float64
		wantSkip       bool
	}{
		{
			name: "burst warming reapplied", label: "burst_warming",
			response:       `{"labels":{"burst_warming":{"status":1}}}`,
			wantMultiplier: 0.5,
		},
		{
			name: "high trust reapplied", label: "highly_trusted",
			response:       `{"labels":{"highly_trusted":{"status":1}}}`,
			wantMultiplier: 1, wantSkip: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemStore(t)
			const did = "did:plc:laggedmodifierclearxx"
			if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
				DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
				CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
			}); err != nil {
				t.Fatalf("InsertMember: %v", err)
			}

			ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.response))
			}))
			t.Cleanup(ospreyAPI.Close)

			enforcer := NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client())
			enforcer.cache[did] = &ospreyEntry{
				activeLabels: map[string]struct{}{tc.label: {}}, fetchedAt: time.Now().UTC(), complete: true,
			}
			recorder := &recordingPolicyTransitionNotifier{}
			reader := &fakeReader{messages: []kafka.Message{{
				Offset: 13,
				Value:  []byte(`{"__action_id":13,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/` + tc.label + `/0"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"lagged-modifier.example"}`),
			}}}
			consumer := newOspreyEventConsumerWithReader(reader, store,
				WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(enforcer))
			if err := consumer.Run(context.Background()); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(recorder.transitions) != 1 {
				t.Fatalf("transitions = %+v, want one modifier clear observation", recorder.transitions)
			}
			got := recorder.transitions[0]
			if got.Active || !got.PolicyStateKnown || got.HourlyLimitMultiplier != tc.wantMultiplier || got.SkipWarming != tc.wantSkip {
				t.Fatalf("lagged modifier clear = %+v, want multiplier=%v skip=%v", got, tc.wantMultiplier, tc.wantSkip)
			}
		})
	}
}

func TestConsumerPolicyClearReportsUnknownWhenAuthoritativeRevalidationFails(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:clearrevalidationdown"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(ospreyAPI.Close)
	enforcer := NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client())
	enforcer.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{"auto_suspended": {}}, fetchedAt: time.Now().UTC(), complete: true,
	}
	recorder := &recordingPolicyTransitionNotifier{}
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 12,
		Value:  []byte(`{"__action_id":12,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/0"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"unknown.example"}`),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(enforcer))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(recorder.transitions) != 1 {
		t.Fatalf("transitions = %+v, want one clear observation", recorder.transitions)
	}
	got := recorder.transitions[0]
	if got.Active || got.PolicyStateKnown {
		t.Fatalf("clear transition = %+v, want effective policy unknown", got)
	}
}

func TestConsumerModifierClearReportsUnknownWhenAuthoritativeRevalidationFails(t *testing.T) {
	for _, label := range []string{"burst_warming", "highly_trusted"} {
		t.Run(label, func(t *testing.T) {
			store := newMemStore(t)
			const did = "did:plc:modifierclearunknown"
			if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
				DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
				CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
			}); err != nil {
				t.Fatalf("InsertMember: %v", err)
			}

			ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			}))
			t.Cleanup(ospreyAPI.Close)

			enforcer := NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client())
			enforcer.cache[did] = &ospreyEntry{
				activeLabels: map[string]struct{}{label: {}}, fetchedAt: time.Now().UTC(), complete: true,
			}
			recorder := &recordingPolicyTransitionNotifier{}
			reader := &fakeReader{messages: []kafka.Message{{
				Offset: 14,
				Value:  []byte(`{"__action_id":14,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/` + label + `/0"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"modifier-unknown.example"}`),
			}}}
			consumer := newOspreyEventConsumerWithReader(reader, store,
				WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(enforcer))
			if err := consumer.Run(context.Background()); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(recorder.transitions) != 1 {
				t.Fatalf("transitions = %+v, want one modifier clear observation", recorder.transitions)
			}
			got := recorder.transitions[0]
			if got.Active || got.PolicyStateKnown || got.HourlyLimitMultiplier != 0 || got.SkipWarming {
				t.Fatalf("modifier clear transition = %+v, want authoritative policy unknown", got)
			}
		})
	}
}

func TestConsumerPolicyClearIncludesRelaySuspension(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:relayblockedpolicyyyyy"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusSuspended, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	recorder := &recordingPolicyTransitionNotifier{}
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 208,
		Value:  []byte(`{"__action_id":208,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/0"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"relay-blocked.example"}`),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder),
		WithPolicyMutationProjector(&fakePolicyMutationProjector{known: true, labels: map[string]struct{}{"auto_suspended": {}}}))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(recorder.transitions) != 1 || !recorder.transitions[0].PolicyStateKnown || !recorder.transitions[0].SendingBlocked {
		t.Fatalf("transitions = %+v, want relay suspension to keep sending blocked", recorder.transitions)
	}
}

func TestConsumerPolicyClearIncludesPendingDeletion(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:deletionblockedpolicy"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if _, err := relaystoretest.CreateDeletionRequest(context.Background(), store, did, "test", now, 24*time.Hour); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}
	recorder := &recordingPolicyTransitionNotifier{}
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 213,
		Value:  []byte(`{"__action_id":213,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/0"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"deletion-blocked.example"}`),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder),
		WithPolicyMutationProjector(&fakePolicyMutationProjector{known: true, labels: map[string]struct{}{"auto_suspended": {}}}))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(recorder.transitions) != 1 || !recorder.transitions[0].PolicyStateKnown || !recorder.transitions[0].SendingBlocked {
		t.Fatalf("transitions = %+v, want pending deletion to keep sending blocked", recorder.transitions)
	}
}

func TestConsumerPolicyClearIncludesPausedSendingDomain(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:pausedpolicydomain"
	const domain = "paused-policy.example"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(context.Background(), store, &relaystore.MemberDomain{
		DID: did, Domain: domain, CreatedAt: now, APIKeyHash: []byte("hash"),
		DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	if err := store.PauseDomain(context.Background(), domain, "reputation threshold"); err != nil {
		t.Fatalf("PauseDomain: %v", err)
	}
	recorder := &recordingPolicyTransitionNotifier{}
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 214,
		Value:  []byte(`{"__action_id":214,"__timestamp":"2026-04-14T01:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/0"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"` + domain + `"}`),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder),
		WithPolicyMutationProjector(&fakePolicyMutationProjector{known: true, labels: map[string]struct{}{"auto_suspended": {}}}))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(recorder.transitions) != 1 || !recorder.transitions[0].PolicyStateKnown || !recorder.transitions[0].SendingBlocked {
		t.Fatalf("transitions = %+v, want paused domain to keep sending blocked", recorder.transitions)
	}
}

func TestConsumerRetriesDurablePolicyOutboxBeforeCommittingKafka(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:durablepolicyoutbox"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	recorder := &recordingPolicyTransitionNotifier{failures: 1}
	projector := &fakePolicyMutationProjector{known: true}
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 209,
		Value:  []byte(`{"__action_id":209,"__timestamp":"2026-04-14T02:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/1"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"durable.example"}`),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(projector))

	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := reader.committed; len(got) != 1 || got[0] != 209 {
		t.Fatalf("committed offsets = %v, want [209] only after retry succeeds", got)
	}
	if len(recorder.transitions) != 2 {
		t.Fatalf("notification attempts = %d, want failed attempt + retry", len(recorder.transitions))
	}
	events, err := store.ListRelayEvents(context.Background(), relaystore.ListRelayEventsFilter{})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("durable relay events = %d, want idempotent single row", len(events))
	}
}

func TestConsumerCommitsPolicyEventForDeletedMember(t *testing.T) {
	store := newMemStore(t)
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 211,
		Value:  []byte(`{"__action_id":211,"__timestamp":"2026-04-14T02:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/1"],"ActionName":"relay_attempt","SenderDID":"did:plc:deletedmember","SenderDomain":"deleted.example"}`),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(&recordingPolicyTransitionNotifier{}))

	// The fake reader ends at EOF; this deadline only bounds a stuck consumer.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := consumer.Run(ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("consumer did not finish the test batch: %v", err)
	}
	if got := reader.committed; len(got) != 1 || got[0] != 211 {
		t.Fatalf("committed offsets = %v, want deleted-member event acknowledged", got)
	}
	events, err := store.ListRelayEvents(context.Background(), relaystore.ListRelayEventsFilter{})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("durable relay events = %d, want event retained for audit", len(events))
	}
}

func TestConsumerRetryDoesNotTreatSameMutationAsStale(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:realprojectorretry"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	enforcer := NewOspreyEnforcer("http://unused.example", nil)
	enforcer.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{}, fetchedAt: time.Date(2026, 4, 14, 1, 0, 0, 0, time.UTC),
		complete: true,
	}
	recorder := &recordingPolicyTransitionNotifier{failures: 1}
	metrics := NewMetrics(prometheus.NewRegistry())
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 210,
		Value:  []byte(`{"__action_id":210,"__timestamp":"2026-04-14T02:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/1"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"retry.example"}`),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithConsumerMetrics(metrics), WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(enforcer))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(recorder.transitions) != 2 || len(reader.committed) != 1 {
		t.Fatalf("attempts=%d commits=%v, want durable retry then one commit", len(recorder.transitions), reader.committed)
	}
	policy := policyFromLabels(enforcer.cache[did].activeLabels)
	if !policy.Suspended {
		t.Fatalf("policy=%+v, want suspension retained", policy)
	}
	if got := testutil.ToFloat64(metrics.EventsConsumerOffset); got != 210 {
		t.Fatalf("consumer offset metric = %v, want committed retry offset 210", got)
	}
}

func TestConsumerTypedNilProjectorStillNotifiesPolicyTransition(t *testing.T) {
	store := newMemStore(t)
	const did = "did:plc:typednilprojector"
	const domain = "typed-nil.example"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
		DID: did, Domain: domain, CreatedAt: now, APIKeyHash: []byte("hash"),
		DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	recorder := &recordingPolicyTransitionNotifier{}
	reader := &fakeReader{messages: []kafka.Message{{
		Offset: 212,
		Value:  []byte(`{"__action_id":212,"__timestamp":"2026-04-14T02:00:00Z","__entity_label_mutations":["SenderDID/auto_suspended/1"],"ActionName":"relay_attempt","SenderDID":"` + did + `","SenderDomain":"` + domain + `"}`),
	}}}
	var disabled *OspreyEnforcer
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithPolicyTransitionNotifier(recorder), WithPolicyMutationProjector(disabled))
	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(recorder.transitions) != 1 || len(reader.committed) != 1 {
		t.Fatalf("transitions=%d commits=%v, want notification and commit with Osprey disabled", len(recorder.transitions), reader.committed)
	}
	if got := recorder.transitions[0]; got.SendingBlocked || got.PolicyStateKnown || got.PolicyEnforced {
		t.Fatalf("transition=%+v, want an explicitly unenforced policy observation", got)
	}
}

func (r *fakeReader) ReadMessage(ctx context.Context) (kafka.Message, error) {
	if r.pos >= len(r.messages) {
		return kafka.Message{}, io.EOF
	}
	m := r.messages[r.pos]
	r.pos++
	return m, nil
}

func (r *fakeReader) FetchMessage(ctx context.Context) (kafka.Message, error) {
	return r.ReadMessage(ctx)
}

func (r *fakeReader) CommitMessages(_ context.Context, messages ...kafka.Message) error {
	for _, message := range messages {
		r.committed = append(r.committed, message.Offset)
	}
	return nil
}

func (r *fakeReader) Close() error {
	r.closed = true
	return nil
}

func TestConsumerInsertsDecodedEvents(t *testing.T) {
	store := newMemStore(t)

	reader := &fakeReader{messages: []kafka.Message{
		{Value: []byte(sampleRelayAttempt), Offset: 10},
		{Value: []byte(sampleDeliveryResult), Offset: 11},
		{Value: []byte(sampleRelayRejected), Offset: 12},
	}}

	c := newOspreyEventConsumerWithReader(reader, store)
	if err := c.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	events, err := store.ListRelayEvents(context.Background(), relaystore.ListRelayEventsFilter{})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("want 3 events persisted, got %d", len(events))
	}
}

func TestConsumerRefusesAmbiguousKafkaTopologyBeforeReading(t *testing.T) {
	store := newMemStore(t)
	reader := &fakeReader{messages: []kafka.Message{{Value: []byte(sampleRelayAttempt), Offset: 1}}}
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithConsumerTopologyCheck(func(context.Context) error {
			return fmt.Errorf("%w: topic has 2 partitions", errUnsafeOspreyTopicTopology)
		}))

	err := consumer.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "topic has 2 partitions") {
		t.Fatalf("Run error = %v, want topology rejection", err)
	}
	if reader.pos != 0 {
		t.Fatalf("reader consumed %d messages before topology validation", reader.pos)
	}
}

func TestConsumerRefusesPartitionAddedWhileRunningBeforePersistence(t *testing.T) {
	store := newMemStore(t)
	reader := &fakeReader{messages: []kafka.Message{{
		Topic: OspreyOutputTopic, Partition: 1, Offset: 0, Value: []byte(sampleRelayAttempt),
	}}}
	consumer := newOspreyEventConsumerWithReader(reader, store)

	err := consumer.Run(context.Background())
	if err == nil || !errors.Is(err, errUnsafeOspreyTopicTopology) {
		t.Fatalf("Run error = %v, want unsafe topology rejection", err)
	}
	events, listErr := store.ListRelayEvents(context.Background(), relaystore.ListRelayEventsFilter{})
	if listErr != nil {
		t.Fatalf("ListRelayEvents: %v", listErr)
	}
	if len(events) != 0 {
		t.Fatalf("persisted %d events from unexpected partition", len(events))
	}
	if len(reader.committed) != 0 {
		t.Fatalf("committed unexpected partition offsets: %v", reader.committed)
	}
}

func TestConsumerRetriesUnavailableKafkaTopologyWithoutReading(t *testing.T) {
	store := newMemStore(t)
	reader := &fakeReader{}
	attempts := 0
	consumer := newOspreyEventConsumerWithReader(reader, store,
		WithConsumerTopologyCheck(func(context.Context) error {
			attempts++
			if attempts == 1 {
				return errors.New("metadata temporarily unavailable")
			}
			return nil
		}))

	if err := consumer.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("topology attempts = %d, want 2", attempts)
	}
	if reader.pos != 0 {
		t.Fatalf("reader consumed %d messages before topology validation", reader.pos)
	}
}

func TestValidateOspreyTopicPartitionsRequiresExactlyOne(t *testing.T) {
	for _, tc := range []struct {
		name       string
		partitions []kafka.Partition
		wantErr    bool
	}{
		{name: "none", wantErr: true},
		{name: "one", partitions: []kafka.Partition{{Topic: OspreyOutputTopic, ID: 0}}},
		{name: "two", partitions: []kafka.Partition{{Topic: OspreyOutputTopic, ID: 0}, {Topic: OspreyOutputTopic, ID: 1}}, wantErr: true},
		{name: "duplicate metadata", partitions: []kafka.Partition{{Topic: OspreyOutputTopic, ID: 0}, {Topic: OspreyOutputTopic, ID: 0}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOspreyTopicPartitions(tc.partitions)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateOspreyTopicPartitions() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestConsumerSkipsBadMessages(t *testing.T) {
	store := newMemStore(t)

	reader := &fakeReader{messages: []kafka.Message{
		{Value: []byte(`not json`), Offset: 1},
		{Value: []byte(sampleRelayAttempt), Offset: 2},
		{Value: []byte(`{"__timestamp":"bogus","ActionName":""}`), Offset: 3}, // missing ActionName
		{Value: []byte(sampleDeliveryResult), Offset: 4},
	}}

	c := newOspreyEventConsumerWithReader(reader, store)
	if err := c.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	events, err := store.ListRelayEvents(context.Background(), relaystore.ListRelayEventsFilter{})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("want 2 good events (bad ones skipped), got %d", len(events))
	}
}

func TestConsumerStopsOnContextCancel(t *testing.T) {
	store := newMemStore(t)
	reader := &blockingReader{}

	c := newOspreyEventConsumerWithReader(reader, store)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	// Give Run a moment to enter the read loop, then cancel.
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not return after ctx cancel")
	}
}

// blockingReader returns context.Canceled when ctx is cancelled, which
// is kafka-go's real behavior when Close is called while ReadMessage
// is blocked.
type blockingReader struct{}

func (b *blockingReader) ReadMessage(ctx context.Context) (kafka.Message, error) {
	<-ctx.Done()
	return kafka.Message{}, context.Canceled
}

func (b *blockingReader) FetchMessage(ctx context.Context) (kafka.Message, error) {
	return b.ReadMessage(ctx)
}

func (b *blockingReader) CommitMessages(context.Context, ...kafka.Message) error { return nil }

func (b *blockingReader) Close() error { return nil }

// --- Test helpers ---

func newMemStore(t *testing.T) *relaystore.Store {
	t.Helper()
	s, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("open mem store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestConsumerRunHandlesTransientReadError verifies the poll loop
// doesn't exit on a non-EOF, non-context error — it logs and retries.
func TestConsumerRunHandlesTransientReadError(t *testing.T) {
	store := newMemStore(t)

	// Emits one transient error, then EOF.
	reader := &errThenEOFReader{err: errors.New("kafka: transient")}
	c := newOspreyEventConsumerWithReader(reader, store)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := c.Run(ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if reader.calls < 2 {
		t.Errorf("want the consumer to retry after transient error, got calls=%d", reader.calls)
	}
}

type errThenEOFReader struct {
	err   error
	calls int
}

func (r *errThenEOFReader) ReadMessage(ctx context.Context) (kafka.Message, error) {
	r.calls++
	if r.calls == 1 {
		return kafka.Message{}, r.err
	}
	return kafka.Message{}, io.EOF
}

func (r *errThenEOFReader) FetchMessage(ctx context.Context) (kafka.Message, error) {
	return r.ReadMessage(ctx)
}

func (r *errThenEOFReader) CommitMessages(context.Context, ...kafka.Message) error { return nil }

func (r *errThenEOFReader) Close() error { return nil }

func TestConsumerMetricsUpdatedOnIngest(t *testing.T) {
	store := newMemStore(t)
	metrics := NewMetrics(prometheus.NewRegistry())

	reader := &fakeReader{messages: []kafka.Message{
		{Value: []byte(sampleRelayAttempt), Offset: 42},
		{Value: []byte(sampleDeliveryResult), Offset: 99},
	}}

	before := float64(time.Now().Unix())

	c := newOspreyEventConsumerWithReader(reader, store, WithConsumerMetrics(metrics))
	if err := c.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	after := float64(time.Now().Unix())

	// The offset gauge should reflect the last consumed message (offset 99).
	gotOffset := testutil.ToFloat64(metrics.EventsConsumerOffset)
	if gotOffset != 99 {
		t.Errorf("EventsConsumerOffset = %v, want 99", gotOffset)
	}

	// The timestamp gauge should be approximately now (within the test window).
	gotTS := testutil.ToFloat64(metrics.EventsConsumerLastIngestTimestamp)
	if gotTS < before || gotTS > after+1 {
		t.Errorf("EventsConsumerLastIngestTimestamp = %v, want between %v and %v", gotTS, before, after+1)
	}
}

func TestConsumerMetricsNotUpdatedOnDecodeError(t *testing.T) {
	store := newMemStore(t)
	metrics := NewMetrics(prometheus.NewRegistry())

	reader := &fakeReader{messages: []kafka.Message{
		{Value: []byte(`not json`), Offset: 5},
	}}

	c := newOspreyEventConsumerWithReader(reader, store, WithConsumerMetrics(metrics))
	if err := c.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// No successful ingest happened, so offset should remain at zero.
	gotOffset := testutil.ToFloat64(metrics.EventsConsumerOffset)
	if gotOffset != 0 {
		t.Errorf("EventsConsumerOffset = %v, want 0 (no successful ingest)", gotOffset)
	}

	// Timestamp should also remain at zero.
	gotTS := testutil.ToFloat64(metrics.EventsConsumerLastIngestTimestamp)
	if math.Abs(gotTS) > 0.001 {
		t.Errorf("EventsConsumerLastIngestTimestamp = %v, want 0 (no successful ingest)", gotTS)
	}

	// A decode error is NOT a Kafka-unreachability signal — it must not
	// inflate the read-error counter, or the #812 alert would page on
	// malformed payloads instead of real connectivity loss.
	if gotErrs := testutil.ToFloat64(metrics.EventsConsumerReadErrors); gotErrs != 0 {
		t.Errorf("EventsConsumerReadErrors = %v, want 0 (decode error is not a read error)", gotErrs)
	}
}

// TestConsumerMetricsRecordsReadError pins the #812 Layer-1 gap: a
// transient Kafka read failure increments the read-error counter. This
// is the alertable Kafka-unreachability signal. Unlike the last-ingest
// gauge — which only advances on real messages and so legitimately goes
// stale during quiet traffic — this counter moves only when a read
// actually fails, so a sustained rate can page without false alarms
// during idle periods.
func TestConsumerMetricsRecordsReadError(t *testing.T) {
	store := newMemStore(t)
	metrics := NewMetrics(prometheus.NewRegistry())

	// One transient read error, then EOF to end the loop.
	reader := &errThenEOFReader{err: errors.New("kafka: connection refused")}
	c := newOspreyEventConsumerWithReader(reader, store, WithConsumerMetrics(metrics))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := testutil.ToFloat64(metrics.EventsConsumerReadErrors); got != 1 {
		t.Errorf("EventsConsumerReadErrors = %v, want 1", got)
	}
}
