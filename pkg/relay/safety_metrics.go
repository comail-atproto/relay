// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type SendingSafetyMetrics struct {
	store *relaystore.Store

	blocks, oldestBlock      *prometheus.Desc
	profiles, alerts         *prometheus.Desc
	oldestAlert              *prometheus.Desc
	notifications, webhooks  *prometheus.Desc
	ospreyMembers, available *prometheus.Desc

	osprey      atomic.Pointer[map[string]ospreySendingState]
	ospreyFresh atomic.Bool
}

func NewSendingSafetyMetrics(reg prometheus.Registerer, store *relaystore.Store) *SendingSafetyMetrics {
	metric := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("atmosphere_relay_"+name, help, labels, nil)
	}
	m := &SendingSafetyMetrics{
		store: store,
		blocks: metric("sending_blocks", "Current sending blocks from Accounts, Relay holds and the last complete Osprey read. The any reason counts each blocked entity once.",
			"scope", "reason", "age"),
		oldestBlock: metric("sending_block_oldest_seconds", "Age in seconds of the oldest known active block from the same sources as sending_blocks.",
			"scope", "reason"),
		profiles:      metric("sentinel_profiles", "Current orange and red Sentinel profiles in Relay storage.", "tier"),
		alerts:        metric("sentinel_unresolved_alerts", "Unresolved Sentinel alerts in Relay storage, including acknowledged alerts.", "tier"),
		oldestAlert:   metric("sentinel_oldest_unresolved_alert_seconds", "Age in seconds of the oldest unresolved Sentinel alert in Relay storage.", "tier"),
		notifications: metric("notification_rows", "Current rows in Relay's persistent notification queue by state.", "state"),
		webhooks:      metric("webhook_delivery_rows", "Current webhook backlog and dead-letter rows in Relay storage. Inbound backlog uses the inbound webhook queue depth metric.", "direction", "state"),
		ospreyMembers: metric("osprey_sending_members", "Members with an effective Osprey sending block or an unenforced enterprise exception, from the last complete Osprey read and current Accounts class.", "decision"),
		available:     metric("safety_snapshot_available", "Whether Relay storage was readable on this scrape and the last Osprey refresh completed. A failed Osprey refresh retains the previous observations.", "source"),
	}
	reg.MustRegister(m)
	return m
}

func (m *SendingSafetyMetrics) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range []*prometheus.Desc{
		m.blocks, m.oldestBlock, m.profiles, m.alerts, m.oldestAlert, m.notifications,
		m.webhooks, m.ospreyMembers, m.available,
	} {
		ch <- desc
	}
}

var safetyReasons = map[string][]string{
	"domain":       {"any", "bounce_rate", "complaint_rate", "other"},
	"member":       {"any", "suspended", "pending", "email_unverified", "no_domain", "account_inactive", "deletion_pending", "all_domains_paused", "bounce_hold", "sentinel_hold", "osprey_suspended", "osprey_spray"},
	"inbox_domain": {"any", "inbox_pause"},
	"inbox_sender": {"any", "suspended", "account_inactive", "deletion_pending", "inbox_pause", "bounce_hold", "sentinel_hold", "osprey_suspended", "osprey_spray", "osprey_complaint"},
}

var safetyAgeBuckets = []string{"under_1h", "1h_to_1d", "1d_to_7d", "7d_or_more", "unknown"}

type safetyBucket struct {
	scope, reason, age string
}

func (m *SendingSafetyMetrics) Collect(ch chan<- prometheus.Metric) {
	emit := func(desc *prometheus.Desc, value float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, value, labels...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	state, err := m.store.ReadSendingSafetyState(ctx)
	emit(m.available, boolGauge(err == nil), "relay")
	emit(m.available, boolGauge(m.ospreyFresh.Load()), "osprey")
	if err != nil {
		return
	}

	now := time.Now().UTC()
	counts := make(map[safetyBucket]float64)
	oldest := make(map[safetyBucket]float64)
	record := func(scope, reason string, since time.Time) {
		age := safetyAge(now, since)
		counts[safetyBucket{scope, reason, safetyAgeBucket(age, since)}]++
		key := safetyBucket{scope: scope, reason: reason}
		oldest[key] = max(oldest[key], age.Seconds())
	}
	recordSender := func(scope string, blocks []relaystore.SendingSafetyBlock) {
		if len(blocks) == 0 {
			return
		}
		var since time.Time
		for _, block := range blocks {
			record(scope, block.Reason, block.Since)
			since = earliestKnown(since, block.Since)
		}
		record(scope, "any", since)
	}

	for _, pause := range state.PausedDomains {
		record("domain", pause.Reason, pause.Since)
		record("domain", "any", pause.Since)
	}
	if !state.InboxDomainPause.IsZero() {
		record("inbox_domain", "inbox_pause", state.InboxDomainPause)
		record("inbox_domain", "any", state.InboxDomainPause)
	}

	var policies map[string]ospreySendingState
	if saved := m.osprey.Load(); saved != nil {
		policies = *saved
	}
	var blocked, exceptions float64
	for did, member := range state.Members {
		policy := policies[did]
		blocks := policy.blocks(member.AccountClass, false)
		if len(blocks) != 0 {
			blocked++
		} else if policy.sprayObserved() && member.AccountClass == relaystore.AccountClassEnterprise {
			exceptions++
		}
		recordSender("member", append(member.Blocks, blocks...))
	}
	for did, blocks := range state.InboxSenders {
		recordSender("inbox_sender", append(blocks, policies[did].blocks(relaystore.AccountClassStandard, true)...))
	}
	for _, blocks := range state.InboxUnregisteredBlocks {
		recordSender("inbox_sender", blocks)
	}
	if policies != nil {
		emit(m.ospreyMembers, blocked, "blocked")
		emit(m.ospreyMembers, exceptions, "enterprise_exception")
	}
	for scope, reasons := range safetyReasons {
		for _, reason := range reasons {
			if policies == nil && strings.HasPrefix(reason, "osprey_") {
				continue
			}
			for _, bucket := range safetyAgeBuckets {
				emit(m.blocks, counts[safetyBucket{scope, reason, bucket}], scope, reason, bucket)
			}
			emit(m.oldestBlock, oldest[safetyBucket{scope: scope, reason: reason}], scope, reason)
		}
	}

	groupCounts := make(map[[2]string]relaystore.SendingSafetyCount)
	for _, count := range state.Counts {
		groupCounts[[2]string{count.Group, count.State}] = count
	}
	for _, tier := range []string{"orange", "red"} {
		emit(m.profiles, float64(groupCounts[[2]string{"profiles", tier}].Count), tier)
		alert := groupCounts[[2]string{"alerts", tier}]
		emit(m.alerts, float64(alert.Count), tier)
		emit(m.oldestAlert, safetyAge(now, alert.Oldest).Seconds(), tier)
	}
	for _, status := range []string{"pending", "retry", "dead_letter"} {
		emit(m.notifications, float64(groupCounts[[2]string{"notifications", status}].Count), status)
	}
	for _, status := range []string{"pending", "dead_letter"} {
		emit(m.webhooks, float64(groupCounts[[2]string{"outbound", status}].Count), "outbound", status)
	}
	emit(m.webhooks, float64(groupCounts[[2]string{"inbound", "dead_letter"}].Count), "inbound", "dead_letter")
}

func boolGauge(ok bool) float64 {
	if ok {
		return 1
	}
	return 0
}

func earliestKnown(a, b time.Time) time.Time {
	if !b.IsZero() && (a.IsZero() || b.Before(a)) {
		return b
	}
	return a
}

func safetyAge(now, since time.Time) time.Duration {
	if since.IsZero() {
		return 0
	}
	return max(0, now.Sub(since))
}

func safetyAgeBucket(age time.Duration, since time.Time) string {
	switch {
	case since.IsZero():
		return "unknown"
	case age < time.Hour:
		return "under_1h"
	case age < 24*time.Hour:
		return "1h_to_1d"
	case age < 7*24*time.Hour:
		return "1d_to_7d"
	default:
		return "7d_or_more"
	}
}

type ospreyLabelReason struct {
	Pending     bool   `json:"pending"`
	Description string `json:"description"`
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at"`
}

type ospreySendingState struct {
	policy *LabelPolicy
	since  map[string]time.Time
}

func (s ospreySendingState) sprayObserved() bool {
	return s.policy != nil && (s.policy.DomainSpraySuspended || s.policy.ContentSpraySuspended)
}

func (s ospreySendingState) blocks(accountClass string, inbox bool) []relaystore.SendingSafetyBlock {
	if s.policy == nil {
		return nil
	}
	var blocks []relaystore.SendingSafetyBlock
	if PolicyBlocksAccount(s.policy, accountClass) {
		if s.policy.Suspended {
			blocks = append(blocks, relaystore.SendingSafetyBlock{Reason: "osprey_suspended", Since: s.since["auto_suspended"]})
		}
		if accountClass != relaystore.AccountClassEnterprise && s.sprayObserved() {
			since := earliestKnown(s.since["domain_spray_suspended"], s.since["content_spray_extreme"])
			blocks = append(blocks, relaystore.SendingSafetyBlock{Reason: "osprey_spray", Since: since})
		}
	}
	if inbox && s.policy.ComplaintReceived {
		blocks = append(blocks, relaystore.SendingSafetyBlock{Reason: "osprey_complaint", Since: s.since["complaint_received"]})
	}
	return blocks
}

func readOspreySendingState(ctx context.Context, enforcer *OspreyEnforcer, did string) (ospreySendingState, error) {
	states, err := enforcer.queryLabelStates(ctx, did)
	if err != nil {
		return ospreySendingState{}, err
	}
	now := time.Now().UTC()
	labels, _, _, _ := activeLabelDetails(states, now)
	since := make(map[string]time.Time)
	for label, state := range states {
		if _, active := labels[label]; !active {
			continue
		}
		var reasons map[string]ospreyLabelReason
		if len(state.Reasons) != 0 && json.Unmarshal(state.Reasons, &reasons) != nil {
			continue
		}
		for _, reason := range reasons {
			expires, _ := time.Parse(time.RFC3339Nano, reason.ExpiresAt)
			if !reason.Pending && (expires.IsZero() || now.Before(expires)) {
				created, _ := time.Parse(time.RFC3339Nano, reason.CreatedAt)
				since[label] = earliestKnown(since[label], created)
			}
		}
	}
	return ospreySendingState{policy: policyFromLabels(labels), since: since}, nil
}

// RefreshOsprey reads current labels without changing the send path's cache.
// Publish only complete sweeps so a failed lookup cannot look like a release.
func (m *SendingSafetyMetrics) RefreshOsprey(ctx context.Context, enforcer *OspreyEnforcer) error {
	state, err := m.store.ReadSendingSafetyState(ctx)
	if err != nil {
		m.ospreyFresh.Store(false)
		return err
	}
	dids := make(map[string]struct{}, len(state.Members)+len(state.InboxSenders))
	for did := range state.Members {
		dids[did] = struct{}{}
	}
	for did := range state.InboxSenders {
		dids[did] = struct{}{}
	}

	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(4)
	var mu sync.Mutex
	policies := make(map[string]ospreySendingState, len(dids))
	for did := range dids {
		if ctx.Err() != nil {
			break
		}
		group.Go(func() error {
			policy, err := readOspreySendingState(ctx, enforcer, did)
			if err != nil {
				return err
			}
			mu.Lock()
			policies[did] = policy
			mu.Unlock()
			return nil
		})
	}
	err = group.Wait()
	if err != nil || len(policies) != len(dids) {
		m.ospreyFresh.Store(false)
		if err != nil {
			return err
		}
		return ctx.Err()
	}
	m.osprey.Store(&policies)
	m.ospreyFresh.Store(true)
	return nil
}

func (m *SendingSafetyMetrics) RunOsprey(ctx context.Context, enforcer *OspreyEnforcer) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		refreshCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err := m.RefreshOsprey(refreshCtx, enforcer)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Print("metrics.osprey_safety: could not refresh all sending policies")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
