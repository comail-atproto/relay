// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Kafka consumer that pulls Osprey's rule-evaluation output
// (osprey.execution_results) into the relay's local SQLite
// `relay_events` table. Replaces the Druid pipeline: we don't need
// analytics-scale infra for this volume and Druid adds 2-18 min of
// publish latency at our low message rate.
//
// Consumer contract:
//   - Kafka resumes from the committed offset for "atmos-relay-events".
//     If none exists, it starts at the earliest available offset. The
//     store's last offset is logged for comparison.
//   - Reads are idempotent on kafka_offset at the store layer, so a
//     rebalance that re-delivers a batch is a no-op.
//   - The topic is required to have exactly one partition. Offsets are scoped
//     to a partition, while the durable audit/idempotency and policy-watermark
//     model intentionally use a single total offset order.
//   - Kafka offsets are committed only after both the relay event and any
//     member-webhook outbox rows are durable. Transient persistence failures
//     retry the same fetched message instead of advancing the partition.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"

	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl"
)

// OspreyOutputTopic is the Kafka topic the Osprey worker publishes
// rule-evaluation results to. Exported for tests that want to assert
// the consumer is reading the right place.
const OspreyOutputTopic = "osprey.execution_results"

const maxOspreyMessageBytes = 1 << 20 // 1 MiB

var errUnsafeOspreyTopicTopology = errors.New("unsafe Osprey Kafka topic topology")

// ospreyConsumerGroupID identifies the relay's consumer in Kafka so
// rebalances stay stable across restarts.
const ospreyConsumerGroupID = "atmos-relay-events"

// kafkaReader is the minimal interface the consumer needs; satisfied
// by *kafka.Reader and by test fakes.
type kafkaReader interface {
	FetchMessage(ctx context.Context) (kafka.Message, error)
	CommitMessages(ctx context.Context, msgs ...kafka.Message) error
	Close() error
}

// OspreyEventStore is the slice of relaystore.Store the consumer uses.
// Narrowed from the full store so tests can substitute a fake.
type OspreyEventStore interface {
	InsertRelayEventIfNew(ctx context.Context, e *relaystore.RelayEvent) (bool, error)
	LastKafkaOffset(ctx context.Context) (int64, error)
	GetMemberPolicyContext(ctx context.Context, did, domain string) (*relaystore.MemberPolicyContext, error)
}

// ConsumerMetrics is the subset of Metrics the event consumer needs.
// Satisfied by *Metrics; tests can substitute a stub or nil.
type ConsumerMetrics interface {
	RecordEventConsumed(offset int64)
	RecordConsumerReadError()
}

// PolicyTransition is the member-visible subset of one Osprey label mutation.
// Only labels that affect effective relay policy are surfaced.
type PolicyTransition struct {
	MemberDID             string
	Domain                string
	Label                 string
	Active                bool
	AccountClass          string
	SendingBlocked        bool
	PolicyStateKnown      bool
	PolicyEnforced        bool
	HourlyLimitMultiplier float64
	SkipWarming           bool
	SourceID              string
}

type PolicyTransitionNotifier interface {
	NotifyPolicyTransition(ctx context.Context, transition PolicyTransition) error
}

// PolicyMutationProjector applies a label mutation to a cached full policy and
// can re-read the live authoritative policy before a clear notification claims
// that sending was restored.
type PolicyMutationProjector interface {
	ApplyPolicyMutation(did, label string, active bool, position PolicyMutationPosition) (policy *LabelPolicy, known, accepted bool, err error)
	GetPolicyAuthoritative(ctx context.Context, did string) (*LabelPolicy, error)
}

// OspreyEventConsumer pulls Osprey execution results from Kafka and
// writes them to the relay's local event store.
type OspreyEventConsumer struct {
	reader          kafkaReader
	store           OspreyEventStore
	metrics         ConsumerMetrics
	policyNotifier  PolicyTransitionNotifier
	policyProjector PolicyMutationProjector
	topologyCheck   func(context.Context) error
	kafkaDialer     *kafka.Dialer
}

// NewOspreyEventConsumer constructs a consumer reading from the given
// broker. The caller is expected to run Run(ctx) in a goroutine and
// Close on shutdown.
func NewOspreyEventConsumer(broker string, store OspreyEventStore, opts ...func(*OspreyEventConsumer)) *OspreyEventConsumer {
	c := &OspreyEventConsumer{store: store, kafkaDialer: &kafka.Dialer{Timeout: 10 * time.Second, DualStack: true}}
	c.topologyCheck = func(ctx context.Context) error { return verifyOspreyTopicTopology(ctx, broker, c.kafkaDialer) }
	for _, o := range opts {
		o(c)
	}
	c.reader = kafka.NewReader(kafka.ReaderConfig{
		Brokers:     []string{broker},
		GroupID:     ospreyConsumerGroupID,
		Topic:       OspreyOutputTopic,
		MinBytes:    1,
		MaxBytes:    10 << 20, // 10 MiB
		MaxWait:     500 * time.Millisecond,
		StartOffset: kafka.FirstOffset, // only used when no committed offset exists
		Dialer:      c.kafkaDialer,
	})
	return c
}

// WithConsumerSASL configures authentication for consumption and metadata checks.
func WithConsumerSASL(mechanism sasl.Mechanism) func(*OspreyEventConsumer) {
	return func(c *OspreyEventConsumer) { c.kafkaDialer.SASLMechanism = mechanism }
}

// WithConsumerTopologyCheck replaces the production Kafka metadata check.
// It is primarily a test seam; production requires exactly one partition so
// partition-scoped offsets remain a valid total order in SQLite and Osprey
// policy watermarks.
func WithConsumerTopologyCheck(check func(context.Context) error) func(*OspreyEventConsumer) {
	return func(c *OspreyEventConsumer) { c.topologyCheck = check }
}

func verifyOspreyTopicTopology(ctx context.Context, broker string, dialer *kafka.Dialer) error {
	conn, err := dialer.DialContext(ctx, "tcp", broker)
	if err != nil {
		return fmt.Errorf("dial Kafka metadata: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	partitions, err := conn.ReadPartitions(OspreyOutputTopic)
	if err != nil {
		return fmt.Errorf("read Kafka topic metadata: %w", err)
	}
	return validateOspreyTopicPartitions(partitions)
}

func validateOspreyTopicPartitions(partitions []kafka.Partition) error {
	ids := make(map[int]struct{})
	for _, partition := range partitions {
		if partition.Topic == OspreyOutputTopic {
			ids[partition.ID] = struct{}{}
		}
	}
	if len(ids) != 1 {
		return fmt.Errorf("%w: topic %s has %d partitions; exactly 1 is required for globally ordered policy events", errUnsafeOspreyTopicTopology, OspreyOutputTopic, len(ids))
	}
	return nil
}

// WithConsumerMetrics sets the metrics recorder for the event consumer.
func WithConsumerMetrics(metrics ConsumerMetrics) func(*OspreyEventConsumer) {
	return func(c *OspreyEventConsumer) { c.metrics = metrics }
}

// WithPolicyTransitionNotifier wires the durable member-webhook projection of
// Osprey policy mutations. Notification runs only after the relay event has
// been inserted successfully, and the notifier's SourceID makes Kafka replay
// idempotent at the webhook outbox.
func WithPolicyTransitionNotifier(notifier PolicyTransitionNotifier) func(*OspreyEventConsumer) {
	return func(c *OspreyEventConsumer) { c.policyNotifier = notifier }
}

// WithPolicyMutationProjector lets notifications describe the effective
// composite policy after a mutation instead of the mutation in isolation.
func WithPolicyMutationProjector(projector PolicyMutationProjector) func(*OspreyEventConsumer) {
	return func(c *OspreyEventConsumer) {
		if projector == nil {
			return
		}
		if enforcer, ok := projector.(*OspreyEnforcer); ok && enforcer == nil {
			return
		}
		c.policyProjector = projector
	}
}

// newOspreyEventConsumerWithReader is the test constructor.
func newOspreyEventConsumerWithReader(r kafkaReader, store OspreyEventStore, opts ...func(*OspreyEventConsumer)) *OspreyEventConsumer {
	c := &OspreyEventConsumer{reader: r, store: store}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Run polls Kafka until ctx is cancelled. Malformed messages are explicitly
// committed so they cannot poison the partition. Persistence failures retry
// the same fetched message until it is durable; no later message is fetched
// first. On ctx.Done the reader is closed by Close, which unblocks FetchMessage.
func (c *OspreyEventConsumer) Run(ctx context.Context) error {
	log.Printf("relay_events.consumer.start: topic=%s group=%s", OspreyOutputTopic, ospreyConsumerGroupID)
	for c.topologyCheck != nil {
		err := c.topologyCheck(ctx)
		if err == nil {
			break
		}
		if errors.Is(err, errUnsafeOspreyTopicTopology) {
			return fmt.Errorf("relay events topology check: %w", err)
		}
		// Broker discovery can be briefly unavailable during coordinated
		// restarts. Retry without consuming anything and surface the same
		// alertable read-error counter instead of taking SMTP submission down.
		log.Printf("relay_events.consumer.topology_unavailable: error=%v", err)
		if c.metrics != nil {
			c.metrics.RecordConsumerReadError()
		}
		if !waitForConsumerRetry(ctx) {
			return nil
		}
	}

	// Log the last stored offset for operators. Kafka manages where to
	// resume reading independently.
	if last, err := c.store.LastKafkaOffset(ctx); err != nil {
		log.Printf("relay_events.consumer.last_offset_error: error=%v", err)
	} else {
		log.Printf("relay_events.consumer.resume_hint: store_last_offset=%d", last)
	}

	for {
		msg, err := c.reader.FetchMessage(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) {
				log.Printf("relay_events.consumer.stop: reason=%v", err)
				return nil
			}
			// Transient error — back off briefly, then keep looping.
			// The counter is the alertable Kafka-unreachability signal.
			// It only moves on real read failures, so
			// a sustained rate pages without idle-traffic false alarms.
			log.Printf("relay_events.consumer.read_error: error=%v", err)
			if c.metrics != nil {
				c.metrics.RecordConsumerReadError()
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
			continue
		}
		// The startup metadata check prevents an unsafe topology from being
		// consumed initially. This per-message assertion also closes the race
		// where an operator adds a partition while the consumer is running:
		// reject it before a partition-scoped offset can enter the store's
		// deliberately global offset namespace.
		if msg.Partition != 0 {
			return fmt.Errorf("relay events runtime topology check: %w: topic %s delivered partition %d; only partition 0 is valid", errUnsafeOspreyTopicTopology, OspreyOutputTopic, msg.Partition)
		}

		for {
			processed, err := c.processMessage(ctx, msg)
			if err != nil {
				log.Printf("relay_events.consumer.process_error: offset=%d error=%v", msg.Offset, err)
				if !waitForConsumerRetry(ctx) {
					return nil
				}
				continue
			}
			if err := c.reader.CommitMessages(ctx, msg); err != nil {
				log.Printf("relay_events.consumer.commit_error: offset=%d error=%v", msg.Offset, err)
				if !waitForConsumerRetry(ctx) {
					return nil
				}
				continue
			}
			if processed && c.metrics != nil {
				c.metrics.RecordEventConsumed(msg.Offset)
			}
			break
		}
	}
}

func waitForConsumerRetry(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(time.Second):
		return true
	}
}

func (c *OspreyEventConsumer) processMessage(ctx context.Context, msg kafka.Message) (bool, error) {
	if len(msg.Value) > maxOspreyMessageBytes {
		log.Printf("relay_events.consumer.oversize: offset=%d bytes=%d limit=%d", msg.Offset, len(msg.Value), maxOspreyMessageBytes)
		return false, nil
	}
	evt, err := decodeOspreyMessage(msg)
	if err != nil {
		log.Printf("relay_events.consumer.decode_error: offset=%d error=%v", msg.Offset, err)
		return false, nil
	}
	inserted, err := c.store.InsertRelayEventIfNew(ctx, evt)
	if err != nil {
		return false, fmt.Errorf("insert relay event: %w", err)
	}
	if err := c.notifyPolicyTransitions(ctx, evt); err != nil {
		return false, fmt.Errorf("project policy notification: %w", err)
	}
	log.Printf("relay_events.consumer.insert: offset=%d action=%s did=%s inserted=%v",
		msg.Offset, evt.ActionName, loghash.ForLog(evt.SenderDID), inserted)
	return true, nil
}

func (c *OspreyEventConsumer) notifyPolicyTransitions(ctx context.Context, evt *relaystore.RelayEvent) error {
	if evt == nil || evt.SenderDID == "" {
		return nil
	}
	type policyMutation struct {
		index  int
		label  string
		active bool
	}
	mutations := make([]policyMutation, 0, len(evt.LabelsApplied))
	for i, mutation := range evt.LabelsApplied {
		parts := strings.Split(mutation, "/")
		if len(parts) != 3 || parts[0] != "SenderDID" || !effectivePolicyLabel(parts[1]) {
			continue
		}
		if parts[2] != "0" && parts[2] != "1" {
			continue
		}
		mutations = append(mutations, policyMutation{index: i, label: parts[1], active: parts[2] == "1"})
	}
	if len(mutations) == 0 {
		return nil
	}

	accountClass := relaystore.AccountClassStandard
	member, err := c.store.GetMemberPolicyContext(ctx, evt.SenderDID, evt.SenderDomain)
	memberMissing := errors.Is(err, sql.ErrNoRows)
	if memberMissing {
		log.Printf("relay_events.consumer.policy_member_missing: did=%s", loghash.ForLog(evt.SenderDID))
	}
	if err != nil && !memberMissing && c.policyNotifier != nil {
		return fmt.Errorf("load member policy context: %w", err)
	}
	relayStateKnown := err == nil && member != nil
	relayBlocked := relayStateKnown && (member.Status != relaystore.StatusActive || member.DeletionPending || !member.DomainOwned || member.DomainPaused)
	if err != nil && !memberMissing {
		log.Printf("relay_events.consumer.policy_member_error: did=%s error=%v", loghash.ForLog(evt.SenderDID), err)
	} else if member != nil && member.AccountClass != "" {
		accountClass = member.AccountClass
	}
	for _, mutation := range mutations {
		var policy *LabelPolicy
		policyKnown := false
		accepted := true
		if c.policyProjector != nil {
			var projectErr error
			policy, policyKnown, accepted, projectErr = c.policyProjector.ApplyPolicyMutation(evt.SenderDID, mutation.label, mutation.active, PolicyMutationPosition{
				ObservedAt: evt.EventTimestamp, HasKafkaOrder: true, ActionID: evt.ActionID,
				KafkaOffset: evt.KafkaOffset, MutationIndex: mutation.index,
			})
			if projectErr != nil {
				return fmt.Errorf("persist policy cache invalidation: %w", projectErr)
			}
		}
		if !accepted {
			log.Printf("relay_events.consumer.policy_stale: did=%s label=%s observed_at=%s",
				loghash.ForLog(evt.SenderDID), mutation.label, evt.EventTimestamp.Format(time.RFC3339Nano))
			continue
		}
		// Inbox actors can send without a Builders account. Their mutations
		// must still invalidate the send-policy cache, but have no Builders
		// account state to report in member webhooks.
		if memberMissing {
			continue
		}
		policyEnforced := c.policyProjector != nil
		// A complete cache snapshot has no Kafka offset boundary. It may already
		// include both this clear and a later reapply while the consumer is still
		// catching up, so the cached projection alone cannot justify telling a
		// member that sending was restored. Re-read Osprey before any clear
		// notification. If that authority is unavailable, keep the event useful
		// but explicitly report the effective state as unknown.
		if policyEnforced && !mutation.active {
			authoritativePolicy, authoritativeErr := c.policyProjector.GetPolicyAuthoritative(ctx, evt.SenderDID)
			if authoritativeErr != nil {
				policy = nil
				policyKnown = false
				log.Printf("relay_events.consumer.policy_clear_revalidation_failed: did=%s label=%s error=%v",
					loghash.ForLog(evt.SenderDID), mutation.label, authoritativeErr)
			} else {
				policy = authoritativePolicy
				policyKnown = true
			}
		}

		// Relay-owned state can change while either an active mutation is
		// projected or a clear is revalidated. Reload it after that work before
		// publishing any known effective state, especially an enterprise policy
		// exception that would otherwise look permissive.
		if policyEnforced {
			freshMember, freshErr := c.store.GetMemberPolicyContext(ctx, evt.SenderDID, evt.SenderDomain)
			if errors.Is(freshErr, sql.ErrNoRows) {
				log.Printf("relay_events.consumer.policy_member_removed_during_revalidation: did=%s", loghash.ForLog(evt.SenderDID))
				return nil
			}
			if freshErr != nil {
				if c.policyNotifier != nil {
					return fmt.Errorf("reload member policy context after policy projection: %w", freshErr)
				}
				relayStateKnown = false
				log.Printf("relay_events.consumer.policy_member_revalidation_error: did=%s error=%v", loghash.ForLog(evt.SenderDID), freshErr)
			} else {
				member = freshMember
				relayStateKnown = member != nil
				relayBlocked = relayStateKnown && (member.Status != relaystore.StatusActive || member.DeletionPending || !member.DomainOwned || member.DomainPaused)
				accountClass = relaystore.AccountClassStandard
				if member != nil && member.AccountClass != "" {
					accountClass = member.AccountClass
				}
			}
		}
		blockedByMutation := policyEnforced && mutation.active && policyLabelBlocksAccount(mutation.label, accountClass)
		sendingBlocked := relayBlocked || blockedByMutation
		if policyKnown && PolicyBlocksAccount(policy, accountClass) {
			sendingBlocked = true
		}
		if c.policyNotifier == nil {
			continue
		}
		var hourlyLimitMultiplier float64
		var skipWarming bool
		if policy != nil {
			hourlyLimitMultiplier = policy.HourlyLimitMultiplier
			skipWarming = policy.SkipWarming
		}
		if err := c.policyNotifier.NotifyPolicyTransition(ctx, PolicyTransition{
			MemberDID:             evt.SenderDID,
			Domain:                evt.SenderDomain,
			Label:                 mutation.label,
			Active:                mutation.active,
			AccountClass:          accountClass,
			SendingBlocked:        sendingBlocked,
			PolicyStateKnown:      relayStateKnown && policyKnown,
			PolicyEnforced:        policyEnforced,
			HourlyLimitMultiplier: hourlyLimitMultiplier,
			SkipWarming:           skipWarming,
			SourceID:              fmt.Sprintf("osprey:%d:%d:%d", evt.ActionID, evt.KafkaOffset, mutation.index),
		}); err != nil {
			return err
		}
	}
	return nil
}

func policyLabelBlocksAccount(label, accountClass string) bool {
	return label == "auto_suspended" ||
		((label == "domain_spray_suspended" || label == "content_spray_extreme") && accountClass != relaystore.AccountClassEnterprise)
}

func effectivePolicyLabel(label string) bool {
	switch label {
	case "auto_suspended", "domain_spray_suspended", "content_spray_extreme", "complaint_received", "burst_warming", "highly_trusted":
		return true
	default:
		return false
	}
}

// Close closes the underlying Kafka reader.
func (c *OspreyEventConsumer) Close() error {
	return c.reader.Close()
}

// ospreyMessage matches the flat JSON shape Osprey's worker emits on
// osprey.execution_results. Every field the admin UI or rules-summary
// page cares about is explicit; the full JSON is preserved in
// RelayEvent.Raw for audit.
//
// Osprey echoes event-data fields back in its worker output using the
// Go-side field name as JSON key (PascalCase). ContentFingerprint is
// nominally only present on relay_attempt events, but we decode it
// unconditionally — non-relay_attempt messages simply have an empty
// string, which matches the column's default.
type ospreyMessage struct {
	ActionID             int64    `json:"__action_id"`
	Timestamp            string   `json:"__timestamp"`
	Verdicts             []string `json:"__verdicts"`
	EntityLabelMutations []string `json:"__entity_label_mutations"`
	ActionName           string   `json:"ActionName"`
	EventType            string   `json:"EventType"`
	SenderDID            string   `json:"SenderDID"`
	SenderDomain         string   `json:"SenderDomain"`
	RecipientDomain      string   `json:"RecipientDomain"`
	SMTPCode             *int     `json:"SMTPCode"`
	DeliveryStatus       string   `json:"DeliveryStatus"`
	RejectReason         string   `json:"RejectReason"`
	ContentFingerprint   string   `json:"ContentFingerprint"`
}

// decodeOspreyMessage turns a kafka.Message into a RelayEvent ready
// for insertion. Exposed to tests so they can feed in captured
// fixtures without needing a broker.
func decodeOspreyMessage(msg kafka.Message) (*relaystore.RelayEvent, error) {
	var om ospreyMessage
	if err := json.Unmarshal(msg.Value, &om); err != nil {
		return nil, fmt.Errorf("unmarshal osprey message: %w", err)
	}

	// Osprey's action_name drives everything downstream. Refuse to
	// insert a message with no action_name — it would render as a
	// blank row in the UI and confuse operators.
	if strings.TrimSpace(om.ActionName) == "" {
		return nil, fmt.Errorf("osprey message missing ActionName")
	}
	if om.SenderDID != "" && !strings.HasPrefix(om.SenderDID, "did:") {
		return nil, fmt.Errorf("osprey message has invalid SenderDID %q", om.SenderDID)
	}

	eventTS, err := parseOspreyTimestamp(om.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("parse __timestamp: %w", err)
	}

	return &relaystore.RelayEvent{
		ActionID:           om.ActionID,
		KafkaOffset:        msg.Offset,
		IngestedAt:         time.Now().UTC(),
		EventTimestamp:     eventTS,
		ActionName:         om.ActionName,
		EventType:          fallback(om.EventType, om.ActionName),
		SenderDID:          om.SenderDID,
		SenderDomain:       om.SenderDomain,
		RecipientDomain:    om.RecipientDomain,
		SMTPCode:           om.SMTPCode,
		DeliveryStatus:     om.DeliveryStatus,
		RejectReason:       om.RejectReason,
		ContentFingerprint: om.ContentFingerprint,
		Verdicts:           om.Verdicts,
		LabelsApplied:      om.EntityLabelMutations,
		Raw:                string(msg.Value),
	}, nil
}

// parseOspreyTimestamp handles both of Osprey's observed timestamp
// formats: RFC3339 with +00:00 offset, and RFC3339 with fractional
// seconds. Kept tolerant because a format surprise shouldn't block
// ingestion.
func parseOspreyTimestamp(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999-07:00",
		"2006-01-02T15:04:05-07:00",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp %q", s)
}

// fallback returns primary if non-empty, otherwise secondary. Used
// when Osprey omits EventType but ActionName is authoritative.
func fallback(primary, secondary string) string {
	if strings.TrimSpace(primary) != "" {
		return primary
	}
	return secondary
}
